package cfprobe

import (
	"encoding/binary"
	"math"
	"testing"
)

func TestDecodeAMDTctlTempC(t *testing.T) {
	// 68.375°C without -49°C offset: 547 * 0.125 = 68.375 -> 68.4
	rawNormal := uint32(547) << 21
	if got, ok := decodeAMDTctlTempC(rawNormal); !ok || got != 68.4 {
		t.Fatalf("decodeAMDTctlTempC(normal) = (%v, %v), want (68.4, true)", got, ok)
	}

	// With bit 19 (-49.0°C offset): raw = 939 -> 117.375 - 49.0 = 68.375 -> 68.4
	rawOffset := (uint32(939) << 21) | (1 << 19)
	if got, ok := decodeAMDTctlTempC(rawOffset); !ok || got != 68.4 {
		t.Fatalf("decodeAMDTctlTempC(offset) = (%v, %v), want (68.4, true)", got, ok)
	}

	if got, ok := decodeAMDTctlTempC(0); ok || got != 0 {
		t.Fatalf("decodeAMDTctlTempC(0) = (%v, %v), want (0, false)", got, ok)
	}
}

func TestDecodeIntelPkgTempC(t *testing.T) {
	tjMax := uint64(100) << 16
	therm := (uint64(1) << 31) | (uint64(36) << 16)
	if got, ok := decodeIntelPkgTempC(tjMax, therm); !ok || got != 64.0 {
		t.Fatalf("decodeIntelPkgTempC = (%v, %v), want (64.0, true)", got, ok)
	}
	if _, ok := decodeIntelPkgTempC(tjMax, 0); ok {
		t.Fatal("expected invalid when bit 31 and readout are both 0")
	}
}

func TestDecodeRAPLWattsWithWrap(t *testing.T) {
	// ESU = 16 -> 1 / 2^16 = 15.258789 uJ per tick.
	// 20W over 2.0s = 40J -> 2,621,440 ticks.
	unitMSR := uint64(16) << 8
	prev := uint32(0xFFFFFF00)
	curr := prev + 2621440
	got, ok := decodeRAPLWatts(prev, curr, unitMSR, 2.0)
	if !ok || math.Abs(got-40.0*0.5) > 0.1 {
		t.Fatalf("decodeRAPLWatts = (%v, %v), want ~20.0", got, ok)
	}
	if _, ok := decodeRAPLWatts(prev, curr, unitMSR, 0.1); ok {
		t.Fatal("expected false for elapsedSec < 0.5")
	}
}

func TestDecodeITE16BitFanRPMAndPWM(t *testing.T) {
	// 1350000 / (249 * 2) = 2710.84 -> 2711 RPM
	if rpm, ok := decodeITE16BitFanRPM(249, 0); !ok || rpm != 2711 {
		t.Fatalf("decodeITE16BitFanRPM(249, 0) = (%d, %v), want (2711, true)", rpm, ok)
	}
	// 1350000 / (300 * 2) = 2250 RPM (300 = 0x012C -> LSB 0x2C, MSB 0x01)
	if rpm, ok := decodeITE16BitFanRPM(0x2C, 0x01); !ok || rpm != 2250 {
		t.Fatalf("decodeITE16BitFanRPM(0x2C, 0x01) = (%d, %v), want (2250, true)", rpm, ok)
	}
	if _, ok := decodeITE16BitFanRPM(0xFF, 0xFF); ok {
		t.Fatal("expected false for disconnected fan 0xFFFF")
	}
	if _, ok := decodeITE16BitFanRPM(0, 0); ok {
		t.Fatal("expected false for 0x0000")
	}
	if pct := decodeITEPWMPct(128); pct != 50 {
		t.Fatalf("decodeITEPWMPct(128) = %d, want 50", pct)
	}
	if !isSupportedITEChipID(0x8613) {
		t.Fatal("0x8613 (IT8613E) must be supported")
	}
	if got := itePWMCtrlReg(0x8613, 1); got != 0x16 {
		t.Fatalf("itePWMCtrlReg(0x8613, 1) = 0x%X, want 0x16", got)
	}
	if got := itePWMCtrlReg(0x8665, 3); got != 0x1E {
		t.Fatalf("itePWMCtrlReg(0x8665, 3) = 0x%X, want 0x1E", got)
	}
	if got := itePWMCtrlReg(0x8613, 5); got != 0 {
		t.Fatalf("itePWMCtrlReg(out of range) = 0x%X, want 0", got)
	}
	if !isITEManualPWMMode(0x00) || isITEManualPWMMode(0x82) {
		t.Fatal("isITEManualPWMMode should be true only when bit 7 is clear")
	}
}

func TestParseStorageTempDescriptor(t *testing.T) {
	buf := make([]byte, 32)
	binary.LittleEndian.PutUint32(buf[0:4], 24)
	binary.LittleEndian.PutUint32(buf[4:8], 40)
	binary.LittleEndian.PutUint16(buf[12:14], 1) // InfoCount = 1
	binary.LittleEndian.PutUint16(buf[26:28], uint16(54))
	if temp, ok := parseStorageTempDescriptor(buf); !ok || temp != 54.0 {
		t.Fatalf("parseStorageTempDescriptor = (%v, %v), want (54.0, true)", temp, ok)
	}
	binary.LittleEndian.PutUint16(buf[12:14], 0)
	if _, ok := parseStorageTempDescriptor(buf); ok {
		t.Fatal("expected false when InfoCount == 0")
	}
}

func TestAssembleWindowsSensors(t *testing.T) {
	if got := assembleWindowsSensors(nil, nil, nil, nil); got != nil {
		t.Fatalf("expected nil on empty Windows sensors, got %+v", got)
	}
	pwm50 := 50
	got := assembleWindowsSensors(
		&SensorTemp{ID: "cpu_tctl", Name: "CPU Tctl", Value: 68.37},
		[]SensorTemp{
			{ID: "nvme1", Name: "NVMe 1", Value: 41},
			{ID: "nvme0", Name: "NVMe 0", Value: 54},
		},
		[]SensorFan{{ID: "fan2", Name: "Fan 2", RPM: 2711, PWM: &pwm50}},
		[]SensorPower{{ID: "apu_ppt", Name: "APU PPT", Watts: 18.44}},
	)
	if got == nil || got.CPUTemp == nil || *got.CPUTemp != 68.4 {
		t.Fatalf("unexpected CPUTemp: %+v", got)
	}
	if len(got.Temps) != 3 || got.Temps[1].ID != "nvme0" || got.Temps[2].ID != "nvme1" {
		t.Fatalf("unexpected sorted Temps: %+v", got.Temps)
	}
	if len(got.Fans) != 1 || got.Fans[0].ID != "fan2" || got.Fans[0].RPM != 2711 {
		t.Fatalf("unexpected Fans: %+v", got.Fans)
	}
	if len(got.Power) != 1 || got.Power[0].Watts != 18.4 {
		t.Fatalf("unexpected Power: %+v", got.Power)
	}
}
