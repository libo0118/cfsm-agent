//go:build linux

package cfprobe

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSensorFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestReadSensorsInfoFromGODYLayout(t *testing.T) {
	root := t.TempDir()
	devRoot := t.TempDir()

	// Create fake device targets for nvme0 and nvme1 so EvalSymlinks resolves stable names.
	nvme0Dev := filepath.Join(devRoot, "nvme0")
	nvme1Dev := filepath.Join(devRoot, "nvme1")
	if err := os.MkdirAll(nvme0Dev, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nvme1Dev, 0o755); err != nil {
		t.Fatal(err)
	}

	// hwmon0: nvme1 (P41 2TB)
	writeSensorFile(t, filepath.Join(root, "hwmon0", "name"), "nvme\n")
	writeSensorFile(t, filepath.Join(root, "hwmon0", "temp1_input"), "44850\n")
	if err := os.Symlink(nvme1Dev, filepath.Join(root, "hwmon0", "device")); err != nil {
		t.Fatal(err)
	}

	// hwmon1: nvme0 (SN810 1TB)
	writeSensorFile(t, filepath.Join(root, "hwmon1", "name"), "nvme\n")
	writeSensorFile(t, filepath.Join(root, "hwmon1", "temp1_input"), "34850\n")
	if err := os.Symlink(nvme0Dev, filepath.Join(root, "hwmon1", "device")); err != nil {
		t.Fatal(err)
	}

	// hwmon2: k10temp
	writeSensorFile(t, filepath.Join(root, "hwmon2", "name"), "k10temp\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp1_label"), "Tctl\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp1_input"), "67875\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp3_label"), "Tccd1\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp3_input"), "64500\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp4_label"), "Tccd2\n")
	writeSensorFile(t, filepath.Join(root, "hwmon2", "temp4_input"), "53000\n")

	// hwmon3 & hwmon4: spd5118 DDR5
	writeSensorFile(t, filepath.Join(root, "hwmon3", "name"), "spd5118\n")
	writeSensorFile(t, filepath.Join(root, "hwmon3", "temp1_input"), "38250\n")
	writeSensorFile(t, filepath.Join(root, "hwmon4", "name"), "spd5118\n")
	writeSensorFile(t, filepath.Join(root, "hwmon4", "temp1_input"), "39750\n")

	// hwmon5: mt7925 wireless (should be ignored)
	writeSensorFile(t, filepath.Join(root, "hwmon5", "name"), "mt7925_phy0\n")
	writeSensorFile(t, filepath.Join(root, "hwmon5", "temp1_input"), "35000\n")

	// hwmon6: amdgpu dGPU RX 7600 XT (sleeping at 0W / 0RPM)
	writeSensorFile(t, filepath.Join(root, "hwmon6", "name"), "amdgpu\n")
	writeSensorFile(t, filepath.Join(root, "hwmon6", "temp1_input"), "45000\n")
	writeSensorFile(t, filepath.Join(root, "hwmon6", "fan1_input"), "0\n")
	writeSensorFile(t, filepath.Join(root, "hwmon6", "power1_average"), "0\n")

	// hwmon7: amdgpu APU Raphael
	writeSensorFile(t, filepath.Join(root, "hwmon7", "name"), "amdgpu\n")
	writeSensorFile(t, filepath.Join(root, "hwmon7", "temp1_input"), "57000\n")
	writeSensorFile(t, filepath.Join(root, "hwmon7", "power1_input"), "41740000\n")

	// hwmon8: it8613 SuperIO
	writeSensorFile(t, filepath.Join(root, "hwmon8", "name"), "it8613\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "fan2_input"), "1804\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm2"), "29\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm2_enable"), "2\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "fan3_input"), "1360\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm3"), "100\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm3_enable"), "2\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "fan4_input"), "1800\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm4"), "29\n")
	writeSensorFile(t, filepath.Join(root, "hwmon8", "pwm4_enable"), "1\n")

	info := readSensorsInfoFrom(root)
	if info == nil {
		t.Fatal("expected non-nil SensorsInfo")
	}
	if info.CPUTemp == nil || *info.CPUTemp != 67.9 {
		t.Fatalf("CPUTemp = %v, want 67.9", info.CPUTemp)
	}
	if len(info.Temps) != 6 {
		t.Fatalf("len(Temps) = %d (%+v), want 6", len(info.Temps), info.Temps)
	}
	if info.Temps[0].ID != "cpu_tctl" || info.Temps[0].Value != 67.9 {
		t.Fatalf("Temps[0] = %+v, want cpu_tctl 67.9", info.Temps[0])
	}
	if info.Temps[1].ID != "cpu_ccd" || info.Temps[1].Value != 64.5 {
		t.Fatalf("Temps[1] = %+v, want cpu_ccd 64.5", info.Temps[1])
	}
	if info.Temps[2].ID != "dgpu" || info.Temps[2].Value != 45.0 {
		t.Fatalf("Temps[2] = %+v, want dgpu 45.0", info.Temps[2])
	}
	if info.Temps[3].ID != "nvme0" || info.Temps[3].Value != 34.9 {
		t.Fatalf("Temps[3] = %+v, want nvme0 34.9", info.Temps[3])
	}
	if info.Temps[4].ID != "nvme1" || info.Temps[4].Value != 44.9 {
		t.Fatalf("Temps[4] = %+v, want nvme1 44.9", info.Temps[4])
	}
	if info.Temps[5].ID != "ram" || info.Temps[5].Value != 39.8 {
		t.Fatalf("Temps[5] = %+v, want ram 39.8", info.Temps[5])
	}

	if len(info.Fans) != 4 {
		t.Fatalf("len(Fans) = %d (%+v), want 4", len(info.Fans), info.Fans)
	}
	if info.Fans[0].ID != "fan2" || info.Fans[0].RPM != 1804 || info.Fans[0].PWM != nil {
		t.Fatalf("Fans[0] = %+v, want fan2 1804 with nil PWM in auto mode", info.Fans[0])
	}
	if info.Fans[1].ID != "fan3" || info.Fans[1].RPM != 1360 || info.Fans[1].PWM != nil {
		t.Fatalf("Fans[1] = %+v, want fan3 1360 with nil PWM in auto mode", info.Fans[1])
	}
	if info.Fans[2].ID != "fan4" || info.Fans[2].RPM != 1800 || info.Fans[2].PWM == nil || *info.Fans[2].PWM != 11 {
		t.Fatalf("Fans[2] = %+v, want fan4 1800/11%% in manual mode", info.Fans[2])
	}
	if info.Fans[3].ID != "dgpu_fan" || info.Fans[3].RPM != 0 {
		t.Fatalf("Fans[3] = %+v, want dgpu_fan 0", info.Fans[3])
	}

	if len(info.Power) != 2 {
		t.Fatalf("len(Power) = %d (%+v), want 2", len(info.Power), info.Power)
	}
	if info.Power[0].ID != "apu_ppt" || info.Power[0].Watts != 41.7 {
		t.Fatalf("Power[0] = %+v, want apu_ppt 41.7", info.Power[0])
	}
	if info.Power[1].ID != "dgpu_ppt" || info.Power[1].Watts != 0.0 {
		t.Fatalf("Power[1] = %+v, want dgpu_ppt 0.0", info.Power[1])
	}
}

func TestReadSensorsInfoFromCoretempAndEmptyVPS(t *testing.T) {
	emptyRoot := t.TempDir()
	if got := readSensorsInfoFrom(emptyRoot); got != nil {
		t.Fatalf("expected nil on empty VPS hwmon, got %+v", got)
	}

	m := Metrics{CPU: "1.00"}
	if _, ok := metricsToMap(m)["sensors_info"]; ok {
		t.Fatal("metricsToMap should omit sensors_info when nil")
	}
	if _, ok := sampleMetricsToMap(m)["sensors_info"]; ok {
		t.Fatal("sampleMetricsToMap should omit sensors_info when nil")
	}

	intelRoot := t.TempDir()
	writeSensorFile(t, filepath.Join(intelRoot, "hwmon0", "name"), "coretemp\n")
	writeSensorFile(t, filepath.Join(intelRoot, "hwmon0", "temp1_label"), "Package id 0\n")
	writeSensorFile(t, filepath.Join(intelRoot, "hwmon0", "temp1_input"), "51000\n")
	got := readSensorsInfoFrom(intelRoot)
	if got == nil || got.CPUTemp == nil || *got.CPUTemp != 51.0 {
		t.Fatalf("intel coretemp got %+v, want CPUTemp 51.0", got)
	}
	m.SensorsInfo = got
	if _, ok := metricsToMap(m)["sensors_info"]; !ok {
		t.Fatal("metricsToMap should include sensors_info when non-nil")
	}
	if _, ok := sampleMetricsToMap(m)["sensors_info"]; !ok {
		t.Fatal("sampleMetricsToMap should include sensors_info when non-nil")
	}
}
