//go:build !linux && !windows

package cfprobe

func readSensorsInfo() *SensorsInfo {
	return nil
}
