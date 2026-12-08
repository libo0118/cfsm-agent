package cfprobe

import (
	"encoding/binary"
	"math"
	"sort"
)

func roundSensor1(v float64) float64 {
	return math.Round(v*10) / 10
}

// decodeAMDTctlTempC converts AMD Family 17h/19h SMN THM_TCON_CUR_TMP (0x00059800)
// to degrees Celsius, applying the -49.0°C offset when bit 19 (CurTmpTjSel) is set.
func decodeAMDTctlTempC(raw uint32) (float64, bool) {
	temp := float64(raw>>21) * 0.125
	if raw&(1<<19) != 0 {
		temp -= 49.0
	}
	if temp <= 0 || temp >= 130 {
		return 0, false
	}
	return roundSensor1(temp), true
}

// decodeIntelPkgTempC converts IA32_TEMPERATURE_TARGET (0x1A2) and
// IA32_PACKAGE_THERM_STATUS (0x1B1) into Intel package temperature in Celsius.
func decodeIntelPkgTempC(tjMaxRaw, thermStatusRaw uint64) (float64, bool) {
	// Bit 31 (Reading Valid) is optional on package therm status on some SKUs,
	// so treat missing bit 31 as invalid only when bit 31 == 0 and readout == 0.
	readout := int((thermStatusRaw >> 16) & 0x7F)
	tjMax := int((tjMaxRaw >> 16) & 0xFF)
	if tjMax <= 0 {
		tjMax = 100
	}
	if thermStatusRaw&(1<<31) == 0 && readout == 0 {
		return 0, false
	}
	temp := float64(tjMax - readout)
	if temp <= 0 || temp >= 130 {
		return 0, false
	}
	return roundSensor1(temp), true
}

// decodeRAPLWatts computes average package/APU power in watts from two 32-bit
// energy counter snapshots and the RAPL power unit MSR (bits [12:8] ESU).
func decodeRAPLWatts(prevEnergy, currEnergy uint32, unitMSR uint64, elapsedSec float64) (float64, bool) {
	if elapsedSec < 0.5 || elapsedSec > 300 {
		return 0, false
	}
	esu := (unitMSR >> 8) & 0x1F
	energyUnit := 1.0 / math.Exp2(float64(esu))
	delta := currEnergy - prevEnergy // unsigned 32-bit wrap-around safe
	watts := float64(delta) * energyUnit / elapsedSec
	if math.IsNaN(watts) || math.IsInf(watts, 0) || watts < 0 || watts >= 600 {
		return 0, false
	}
	return roundSensor1(watts), true
}

// decodeITE16BitFanRPM converts an IT86xx/IT87xx 16-bit fan tachometer reading
// (LSB + MSB) using the standard 1350000 / (count * 2) formula.
func decodeITE16BitFanRPM(lsb, msb byte) (int, bool) {
	count := (uint16(msb) << 8) | uint16(lsb)
	if count == 0 || count == 0xFFFF {
		return 0, false
	}
	rpm := int(math.Round(1350000.0 / (float64(count) * 2.0)))
	if rpm < 100 || rpm > 25000 {
		return 0, false
	}
	return rpm, true
}

func decodeITEPWMPct(duty byte) int {
	return int(math.Round(float64(duty) * 100.0 / 255.0))
}

// itePWMCtrlReg returns the ITE SuperIO PWM control register (bit 7 = automatic SmartGuardian mode)
// matching Linux it87.c IT87_REG_PWM / IT87_REG_PWM_8665 for channels 0..4.
func itePWMCtrlReg(chipID uint16, ch int) byte {
	if ch < 0 || ch >= 5 {
		return 0
	}
	if chipID == 0x8665 {
		regs := [5]byte{0x15, 0x16, 0x17, 0x1E, 0x1F}
		return regs[ch]
	}
	regs := [5]byte{0x15, 0x16, 0x17, 0x7F, 0xA7}
	return regs[ch]
}

// isITEManualPWMMode reports whether an ITE PWM control register is in software manual mode
// (bit 7 clear). In BIOS SmartGuardian automatic mode (bit 7 set), the duty register stores
// only the static start PWM rather than live instantaneous duty.
func isITEManualPWMMode(ctrl byte) bool {
	return ctrl&0x80 == 0
}

func isSupportedITEChipID(id uint16) bool {
	switch id {
	case 0x8603, 0x8606, 0x8607, 0x8613, 0x8620, 0x8622, 0x8625, 0x8628,
		0x8655, 0x8665, 0x8686, 0x8688, 0x8689, 0x8696, 0x8728, 0x8772:
		return true
	default:
		return false
	}
}

// parseStorageTempDescriptor extracts the primary composite temperature from a
// Win32 STORAGE_TEMPERATURE_DATA_DESCRIPTOR buffer (IOCTL_STORAGE_QUERY_PROPERTY
// with StorageDeviceTemperatureProperty).
func parseStorageTempDescriptor(buf []byte) (float64, bool) {
	// sizeof(STORAGE_TEMPERATURE_DATA_DESCRIPTOR header) = 24 bytes,
	// first STORAGE_TEMPERATURE_INFO follows at offset 24 (Temperature int16 at +2 -> offset 26).
	if len(buf) < 28 {
		return 0, false
	}
	infoCount := binary.LittleEndian.Uint16(buf[12:14])
	if infoCount == 0 {
		return 0, false
	}
	rawTemp := int16(binary.LittleEndian.Uint16(buf[26:28]))
	temp := float64(rawTemp)
	if temp <= 0 || temp >= 130 {
		return 0, false
	}
	return roundSensor1(temp), true
}

func assembleWindowsSensors(cpuTemp *SensorTemp, diskTemps []SensorTemp, fans []SensorFan, power []SensorPower) *SensorsInfo {
	var topCPUTemp *float64
	var temps []SensorTemp
	if cpuTemp != nil && cpuTemp.Value > 0 && cpuTemp.Value < 130 {
		v := roundSensor1(cpuTemp.Value)
		topCPUTemp = &v
		temps = append(temps, SensorTemp{
			ID:    cpuTemp.ID,
			Name:  cpuTemp.Name,
			Value: v,
		})
	}

	if len(diskTemps) > 0 {
		sortedDisks := append([]SensorTemp(nil), diskTemps...)
		sort.Slice(sortedDisks, func(i, j int) bool {
			return sortedDisks[i].ID < sortedDisks[j].ID
		})
		for _, dt := range sortedDisks {
			if dt.Value > 0 && dt.Value < 130 {
				temps = append(temps, SensorTemp{
					ID:    dt.ID,
					Name:  dt.Name,
					Value: roundSensor1(dt.Value),
				})
			}
		}
	}

	var outFans []SensorFan
	for _, f := range fans {
		if f.RPM >= 0 {
			outFans = append(outFans, f)
		}
	}

	var outPower []SensorPower
	for _, p := range power {
		if !math.IsNaN(p.Watts) && !math.IsInf(p.Watts, 0) && p.Watts >= 0 {
			outPower = append(outPower, SensorPower{
				ID:    p.ID,
				Name:  p.Name,
				Watts: roundSensor1(p.Watts),
			})
		}
	}

	if len(temps) == 0 && len(outFans) == 0 && len(outPower) == 0 {
		return nil
	}

	return &SensorsInfo{
		CPUTemp: topCPUTemp,
		Temps:   temps,
		Fans:    outFans,
		Power:   outPower,
	}
}
