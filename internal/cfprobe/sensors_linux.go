//go:build linux

package cfprobe

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const defaultHwmonRoot = "/sys/class/hwmon"

func readSensorsInfo() *SensorsInfo {
	return readSensorsInfoFrom(defaultHwmonRoot)
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func readSysInt(path string) (int64, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readValidTempC(path string) (float64, bool) {
	raw, ok := readSysInt(path)
	if !ok {
		return 0, false
	}
	c := float64(raw) / 1000.0
	if c <= 0 || c >= 130 {
		return 0, false
	}
	return round1(c), true
}

func readPowerWatts(dir string, preferAverage bool) (float64, bool) {
	first, second := "power1_input", "power1_average"
	if preferAverage {
		first, second = "power1_average", "power1_input"
	}
	for _, name := range []string{first, second} {
		raw, ok := readSysInt(filepath.Join(dir, name))
		if !ok || raw < 0 {
			continue
		}
		return round1(float64(raw) / 1_000_000.0), true
	}
	return 0, false
}

func isSuperIOHwmon(name string) bool {
	return strings.HasPrefix(name, "it86") ||
		strings.HasPrefix(name, "it87") ||
		strings.HasPrefix(name, "nct6") ||
		strings.HasPrefix(name, "f718")
}

// isStaticITEAutoPWM reports whether an it86xx/it87xx channel is under BIOS automatic
// SmartGuardian control (pwmN_enable >= 2), where sysfs pwmN reflects only the static
// auto_start baseline rather than live PWM output.
func isStaticITEAutoPWM(hwmonName, dir string, idx int) bool {
	if !strings.HasPrefix(hwmonName, "it86") && !strings.HasPrefix(hwmonName, "it87") {
		return false
	}
	enable, ok := readSysInt(filepath.Join(dir, fmt.Sprintf("pwm%d_enable", idx)))
	return ok && enable >= 2
}

func isWirelessHwmon(name string) bool {
	return strings.HasPrefix(name, "mt79") ||
		strings.HasPrefix(name, "iwlwifi") ||
		strings.HasPrefix(name, "ath") ||
		strings.HasPrefix(name, "rtw")
}

func readSensorsInfoFrom(hwmonRoot string) *SensorsInfo {
	entries, err := os.ReadDir(hwmonRoot)
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var (
		cpuTemp    *float64
		cpuTemps   []SensorTemp
		gpuTemps   []SensorTemp
		nvmeTemps  []SensorTemp
		hasRAMTemp bool
		ramMaxTemp float64

		boardFans []SensorFan
		gpuFans   []SensorFan

		apuPowers []SensorPower
		gpuPowers []SensorPower

		hasCPUTctl bool
		hasCPUPkg  bool
		dgpuIndex  int
		apuIndex   int
	)

	for _, entry := range entries {
		dir := filepath.Join(hwmonRoot, entry.Name())
		name := strings.ToLower(readSmallFile(filepath.Join(dir, "name")))
		if name == "" || isWirelessHwmon(name) {
			continue
		}

		switch {
		case name == "k10temp":
			var tctlVal *float64
			var ccdMax float64
			hasCCD := false

			tempFiles, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
			sort.Strings(tempFiles)
			for _, tf := range tempFiles {
				base := filepath.Base(tf)
				idx := strings.TrimSuffix(strings.TrimPrefix(base, "temp"), "_input")
				label := strings.TrimSpace(readSmallFile(filepath.Join(dir, "temp"+idx+"_label")))
				val, ok := readValidTempC(tf)
				if !ok {
					continue
				}
				switch {
				case strings.EqualFold(label, "Tctl") || (label == "" && idx == "1"):
					v := val
					tctlVal = &v
				case strings.HasPrefix(strings.ToLower(label), "tccd"):
					if !hasCCD || val > ccdMax {
						ccdMax = val
						hasCCD = true
					}
				}
			}
			if tctlVal != nil && !hasCPUTctl {
				hasCPUTctl = true
				v := *tctlVal
				cpuTemp = &v
				cpuTemps = append(cpuTemps, SensorTemp{ID: "cpu_tctl", Name: "CPU Tctl", Value: v})
			}
			if hasCCD {
				cpuTemps = append(cpuTemps, SensorTemp{ID: "cpu_ccd", Name: "CPU CCD", Value: ccdMax})
			}

		case name == "coretemp":
			if hasCPUTctl || hasCPUPkg {
				continue
			}
			var pkgVal *float64
			var fallbackVal *float64
			tempFiles, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
			sort.Strings(tempFiles)
			for _, tf := range tempFiles {
				base := filepath.Base(tf)
				idx := strings.TrimSuffix(strings.TrimPrefix(base, "temp"), "_input")
				label := strings.TrimSpace(readSmallFile(filepath.Join(dir, "temp"+idx+"_label")))
				val, ok := readValidTempC(tf)
				if !ok {
					continue
				}
				if fallbackVal == nil {
					v := val
					fallbackVal = &v
				}
				if strings.HasPrefix(strings.ToLower(label), "package") {
					v := val
					pkgVal = &v
					break
				}
			}
			chosen := pkgVal
			if chosen == nil {
				chosen = fallbackVal
			}
			if chosen != nil {
				hasCPUPkg = true
				v := *chosen
				if cpuTemp == nil {
					cpuTemp = &v
				}
				cpuTemps = append(cpuTemps, SensorTemp{ID: "cpu_pkg", Name: "CPU Pkg", Value: v})
			}

		case name == "amdgpu":
			// Only read hwmon sysfs attributes (temp1_input, fan1_input, power1_average/power1_input).
			// Never read DRM gpu_busy_percent or VRAM sysfs files here so sleeping dGPUs stay at 0.00 W / 0 RPM.
			isDGPU := fileExists(filepath.Join(dir, "fan1_input")) || fileExists(filepath.Join(dir, "power1_average"))
			if isDGPU {
				idSuffix := ""
				nameSuffix := ""
				if dgpuIndex > 0 {
					idSuffix = fmt.Sprintf("_%d", dgpuIndex)
					nameSuffix = fmt.Sprintf(" %d", dgpuIndex+1)
				}
				dgpuIndex++

				if val, ok := readValidTempC(filepath.Join(dir, "temp1_input")); ok {
					gpuTemps = append(gpuTemps, SensorTemp{
						ID:    "dgpu" + idSuffix,
						Name:  "dGPU" + nameSuffix,
						Value: val,
					})
				}
				if rpm, ok := readSysInt(filepath.Join(dir, "fan1_input")); ok && rpm >= 0 {
					gpuFans = append(gpuFans, SensorFan{
						ID:   "dgpu_fan" + idSuffix,
						Name: "dGPU Fan" + nameSuffix,
						RPM:  int(rpm),
					})
				}
				if watts, ok := readPowerWatts(dir, true); ok {
					gpuPowers = append(gpuPowers, SensorPower{
						ID:    "dgpu_ppt" + idSuffix,
						Name:  "dGPU PPT" + nameSuffix,
						Watts: watts,
					})
				}
			} else {
				idSuffix := ""
				nameSuffix := ""
				if apuIndex > 0 {
					idSuffix = fmt.Sprintf("_%d", apuIndex)
					nameSuffix = fmt.Sprintf(" %d", apuIndex+1)
				}
				apuIndex++

				if watts, ok := readPowerWatts(dir, false); ok {
					apuPowers = append(apuPowers, SensorPower{
						ID:    "apu_ppt" + idSuffix,
						Name:  "APU PPT" + nameSuffix,
						Watts: watts,
					})
				}
			}

		case name == "nvme":
			val, ok := readValidTempC(filepath.Join(dir, "temp1_input"))
			if !ok {
				continue
			}
			devID := ""
			if target, err := filepath.EvalSymlinks(filepath.Join(dir, "device")); err == nil {
				base := filepath.Base(target)
				if strings.HasPrefix(base, "nvme") {
					devID = base
				}
			}
			if devID == "" {
				devID = fmt.Sprintf("nvme%d", len(nvmeTemps))
			}
			label := "NVMe " + strings.TrimPrefix(devID, "nvme")
			nvmeTemps = append(nvmeTemps, SensorTemp{
				ID:    devID,
				Name:  strings.TrimSpace(label),
				Value: val,
			})

		case name == "spd5118" || name == "jc42":
			if val, ok := readValidTempC(filepath.Join(dir, "temp1_input")); ok {
				if !hasRAMTemp || val > ramMaxTemp {
					ramMaxTemp = val
					hasRAMTemp = true
				}
			}

		case isSuperIOHwmon(name):
			fanFiles, _ := filepath.Glob(filepath.Join(dir, "fan*_input"))
			type fanEntry struct {
				idx int
				fan SensorFan
			}
			var found []fanEntry
			for _, ff := range fanFiles {
				base := filepath.Base(ff)
				idxStr := strings.TrimSuffix(strings.TrimPrefix(base, "fan"), "_input")
				idx, err := strconv.Atoi(idxStr)
				if err != nil {
					continue
				}
				rpm, ok := readSysInt(ff)
				if !ok || rpm < 0 {
					continue
				}
				sf := SensorFan{
					ID:   fmt.Sprintf("fan%d", idx),
					Name: fmt.Sprintf("Fan %d", idx),
					RPM:  int(rpm),
				}
				if !isStaticITEAutoPWM(name, dir, idx) {
					if pwmRaw, ok := readSysInt(filepath.Join(dir, fmt.Sprintf("pwm%d", idx))); ok && pwmRaw >= 0 && pwmRaw <= 255 {
						pct := int(math.Round(float64(pwmRaw) * 100.0 / 255.0))
						sf.PWM = &pct
					}
				}
				found = append(found, fanEntry{idx: idx, fan: sf})
			}
			sort.Slice(found, func(i, j int) bool {
				return found[i].idx < found[j].idx
			})
			for _, item := range found {
				boardFans = append(boardFans, item.fan)
			}
		}
	}

	sort.Slice(nvmeTemps, func(i, j int) bool {
		return nvmeTemps[i].ID < nvmeTemps[j].ID
	})

	var temps []SensorTemp
	temps = append(temps, cpuTemps...)
	temps = append(temps, gpuTemps...)
	temps = append(temps, nvmeTemps...)
	if hasRAMTemp {
		temps = append(temps, SensorTemp{ID: "ram", Name: "RAM", Value: ramMaxTemp})
	}

	var fans []SensorFan
	fans = append(fans, boardFans...)
	fans = append(fans, gpuFans...)

	var power []SensorPower
	power = append(power, apuPowers...)
	power = append(power, gpuPowers...)

	if len(temps) == 0 && len(fans) == 0 && len(power) == 0 {
		return nil
	}

	return &SensorsInfo{
		CPUTemp: cpuTemp,
		Temps:   temps,
		Fans:    fans,
		Power:   power,
	}
}
