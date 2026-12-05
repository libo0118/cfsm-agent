//go:build !linux

package cfprobe

func readSensorsInfo() *SensorsInfo {
	return nil
}
