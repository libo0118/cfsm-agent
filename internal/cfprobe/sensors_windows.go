//go:build windows

package cfprobe

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winIoctlStorageQueryProperty         = 0x002D1400
	winStorageDeviceProperty             = 0
	winStorageDeviceTemperatureProperty  = 51
	winStorageAdapterTemperatureProperty = 52
	winStoragePropertyStandardQuery      = 0
	winStorageBusTypeNVMe                = 17

	winAMDTHMTconCurTmpSMN = 0x00059800
	winAMDMsrPwrUnit       = 0xC0010299
	winAMDMsrPkgEnergyStat = 0xC001029B

	winIntelMsrTempTarget  = 0x000001A2
	winIntelMsrPkgTherm    = 0x000001B1
	winIntelMsrRaplUnit    = 0x00000606
	winIntelMsrPkgEnergy   = 0x00000611

	winWaitObject0   = 0x00000000
	winWaitAbandoned = 0x00000080

	winDiskScanLimit    = 8
	winECBusyRetryLimit = 8
)

var (
	procWinCreateMutexW  = modKernel32.NewProc("CreateMutexW")
	procWinReleaseMutex  = modKernel32.NewProc("ReleaseMutex")
	winPawnIOLoadOnce    sync.Once
	winPawnIODLL         *windows.LazyDLL
	procPawnIOOpen       *windows.LazyProc
	procPawnIOLoad       *windows.LazyProc
	procPawnIOExecute    *windows.LazyProc
	procPawnIOClose      *windows.LazyProc
	winPawnIOAvailable   bool
	winSensorsStateMu    sync.Mutex
	winSensorsState      windowsSensorCollector
)

type winStoragePropertyQuery struct {
	PropertyId           uint32
	QueryType            uint32
	AdditionalParameters [4]byte
}

type pawnioSession struct {
	handle windows.Handle
}

type windowsITEState struct {
	probed     bool
	supported  bool
	session    *pawnioSession
	slot       uint64
	chipID     uint16
	ecAddrPort uint64
	ecDataPort uint64
}

type windowsCPUState struct {
	probed       bool
	kind         string // "amd" | "intel" | ""
	session      *pawnioSession
	raplUnit     uint64
	hasUnit      bool
	hasPrevE     bool
	prevEnergy   uint32
	prevSampleAt time.Time
}

type windowsSensorCollector struct {
	ite windowsITEState
	cpu windowsCPUState
}

func readSensorsInfo() *SensorsInfo {
	diskTemps := readWindowsStorageTemps()

	winSensorsStateMu.Lock()
	defer winSensorsStateMu.Unlock()

	var cpuTemp *SensorTemp
	var power []SensorPower
	var fans []SensorFan

	if ensurePawnIOAvailable() {
		cpuTemp, power = winSensorsState.cpu.sample()
		fans = winSensorsState.ite.sample()
	}

	return assembleWindowsSensors(cpuTemp, diskTemps, fans, power)
}

func readWindowsStorageTemps() []SensorTemp {
	var temps []SensorTemp
	nvmeCount := 0
	diskCount := 0

	for idx := 0; idx < winDiskScanLimit; idx++ {
		path := `\\.\PhysicalDrive` + strconv.Itoa(idx)
		h, err := openWindowsDeviceForQuery(path)
		if err != nil {
			if idx == 0 {
				continue
			}
			// PhysicalDrive numbers are contiguous on Windows, but gaps can occur
			// with hot-unplugged USB drives; keep probing up to winDiskScanLimit.
			continue
		}

		isNVMe := queryWindowsDriveIsNVMe(h)
		tempC, ok := queryWindowsDriveTempC(h)
		_ = windows.CloseHandle(h)
		if !ok {
			continue
		}

		if isNVMe {
			id := fmt.Sprintf("nvme%d", nvmeCount)
			name := fmt.Sprintf("NVMe %d", nvmeCount)
			nvmeCount++
			temps = append(temps, SensorTemp{ID: id, Name: name, Value: tempC})
		} else {
			id := fmt.Sprintf("disk%d", diskCount)
			name := fmt.Sprintf("Disk %d", diskCount)
			diskCount++
			temps = append(temps, SensorTemp{ID: id, Name: name, Value: tempC})
		}
	}

	return temps
}

func openWindowsDeviceForQuery(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	h, err := windows.CreateFile(p, 0, share, nil, windows.OPEN_EXISTING, 0, 0)
	if err == nil {
		return h, nil
	}
	return windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, 0, 0)
}

func queryWindowsDriveIsNVMe(h windows.Handle) bool {
	q := winStoragePropertyQuery{
		PropertyId: winStorageDeviceProperty,
		QueryType:  winStoragePropertyStandardQuery,
	}
	buf := make([]byte, 512)
	var bytesRet uint32
	err := windows.DeviceIoControl(
		h,
		winIoctlStorageQueryProperty,
		(*byte)(unsafe.Pointer(&q)),
		uint32(unsafe.Sizeof(q)),
		&buf[0],
		uint32(len(buf)),
		&bytesRet,
		nil,
	)
	if err != nil || bytesRet < 32 {
		return false
	}
	busType := uint32(buf[28]) | uint32(buf[29])<<8 | uint32(buf[30])<<16 | uint32(buf[31])<<24
	return busType == winStorageBusTypeNVMe
}

func queryWindowsDriveTempC(h windows.Handle) (float64, bool) {
	buf := make([]byte, 512)
	for _, propID := range []uint32{winStorageDeviceTemperatureProperty, winStorageAdapterTemperatureProperty} {
		q := winStoragePropertyQuery{
			PropertyId: propID,
			QueryType:  winStoragePropertyStandardQuery,
		}
		var bytesRet uint32
		err := windows.DeviceIoControl(
			h,
			winIoctlStorageQueryProperty,
			(*byte)(unsafe.Pointer(&q)),
			uint32(unsafe.Sizeof(q)),
			&buf[0],
			uint32(len(buf)),
			&bytesRet,
			nil,
		)
		if err != nil || bytesRet < 28 {
			continue
		}
		if temp, ok := parseStorageTempDescriptor(buf[:bytesRet]); ok {
			return temp, true
		}
	}
	return 0, false
}

func ensurePawnIOAvailable() bool {
	winPawnIOLoadOnce.Do(func() {
		var candidates []string
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			candidates = append(candidates, filepath.Join(pf, "PawnIO", "PawnIOLib.dll"))
		}
		candidates = append(candidates, `C:\Program Files\PawnIO\PawnIOLib.dll`)
		if exePath, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exePath), "PawnIOLib.dll"))
		}
		candidates = append(candidates, "PawnIOLib.dll")

		for _, path := range candidates {
			if filepath.IsAbs(path) {
				if _, err := os.Stat(path); err != nil {
					continue
				}
			}
			dll := windows.NewLazyDLL(path)
			if err := dll.Load(); err != nil {
				continue
			}
			pOpen := dll.NewProc("pawnio_open")
			pLoad := dll.NewProc("pawnio_load")
			pExec := dll.NewProc("pawnio_execute")
			pClose := dll.NewProc("pawnio_close")
			if err := pOpen.Find(); err != nil {
				continue
			}
			if err := pLoad.Find(); err != nil {
				continue
			}
			if err := pExec.Find(); err != nil {
				continue
			}
			if err := pClose.Find(); err != nil {
				continue
			}
			winPawnIODLL = dll
			procPawnIOOpen = pOpen
			procPawnIOLoad = pLoad
			procPawnIOExecute = pExec
			procPawnIOClose = pClose
			winPawnIOAvailable = true
			return
		}
	})
	return winPawnIOAvailable
}

func openPawnIOSession(blob []byte) (*pawnioSession, error) {
	if !winPawnIOAvailable || len(blob) == 0 {
		return nil, fmt.Errorf("pawnio unavailable")
	}
	var handle windows.Handle
	hr, _, _ := procPawnIOOpen.Call(uintptr(unsafe.Pointer(&handle)))
	if int32(hr) < 0 || handle == 0 {
		return nil, fmt.Errorf("pawnio_open failed: 0x%08X", uint32(hr))
	}
	hr, _, _ = procPawnIOLoad.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&blob[0])),
		uintptr(len(blob)),
	)
	if int32(hr) < 0 {
		_, _, _ = procPawnIOClose.Call(uintptr(handle))
		return nil, fmt.Errorf("pawnio_load failed: 0x%08X", uint32(hr))
	}
	return &pawnioSession{handle: handle}, nil
}

func (s *pawnioSession) close() {
	if s != nil && s.handle != 0 && procPawnIOClose != nil {
		_, _, _ = procPawnIOClose.Call(uintptr(s.handle))
		s.handle = 0
	}
}

func (s *pawnioSession) execute(name string, in []uint64, outSize int) ([]uint64, error) {
	if s == nil || s.handle == 0 {
		return nil, fmt.Errorf("pawnio session closed")
	}
	nameBytes := append([]byte(name), 0)
	var inPtr uintptr
	if len(in) > 0 {
		inPtr = uintptr(unsafe.Pointer(&in[0]))
	}
	var out []uint64
	var outPtr uintptr
	if outSize > 0 {
		out = make([]uint64, outSize)
		outPtr = uintptr(unsafe.Pointer(&out[0]))
	}
	var retCount uintptr
	hr, _, _ := procPawnIOExecute.Call(
		uintptr(s.handle),
		uintptr(unsafe.Pointer(&nameBytes[0])),
		inPtr,
		uintptr(len(in)),
		outPtr,
		uintptr(outSize),
		uintptr(unsafe.Pointer(&retCount)),
	)
	if int32(hr) < 0 {
		return nil, fmt.Errorf("pawnio_execute(%s) failed: 0x%08X", name, uint32(hr))
	}
	if outSize > 0 && int(retCount) < len(out) {
		out = out[:int(retCount)]
	}
	return out, nil
}

func withWindowsNamedMutex(names []string, timeoutMs uint32, fn func()) {
	var acquired windows.Handle
	for _, name := range names {
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		h, _, _ := procWinCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(p)))
		if h != 0 {
			acquired = windows.Handle(h)
			break
		}
	}
	if acquired != 0 {
		defer windows.CloseHandle(acquired)
		event, _ := windows.WaitForSingleObject(acquired, timeoutMs)
		if event == winWaitObject0 || event == winWaitAbandoned {
			defer func() {
				_, _, _ = procWinReleaseMutex.Call(uintptr(acquired))
			}()
		}
	}
	fn()
}

func (c *windowsCPUState) init() {
	if c.probed {
		return
	}
	c.probed = true

	if len(pawnioModAMDFamily17) > 0 {
		if sess, err := openPawnIOSession(pawnioModAMDFamily17); err == nil {
			c.session = sess
			c.kind = "amd"
			if out, err := sess.execute("ioctl_read_msr", []uint64{winAMDMsrPwrUnit}, 1); err == nil && len(out) == 1 {
				c.raplUnit = out[0]
				c.hasUnit = true
			}
			return
		}
	}
	if len(pawnioModIntelMSR) > 0 {
		if sess, err := openPawnIOSession(pawnioModIntelMSR); err == nil {
			c.session = sess
			c.kind = "intel"
			if out, err := sess.execute("ioctl_read_msr", []uint64{winIntelMsrRaplUnit}, 1); err == nil && len(out) == 1 {
				c.raplUnit = out[0]
				c.hasUnit = true
			}
			return
		}
	}
}

func (c *windowsCPUState) sample() (*SensorTemp, []SensorPower) {
	c.init()
	if c.session == nil || c.kind == "" {
		return nil, nil
	}

	now := time.Now()
	switch c.kind {
	case "amd":
		var tempPtr *SensorTemp
		withWindowsNamedMutex([]string{`Global\Access_PCI`, `Access_PCI`}, 400, func() {
			if out, err := c.session.execute("ioctl_read_smn", []uint64{winAMDTHMTconCurTmpSMN}, 1); err == nil && len(out) == 1 {
				if t, ok := decodeAMDTctlTempC(uint32(out[0])); ok {
					tempPtr = &SensorTemp{ID: "cpu_tctl", Name: "CPU Tctl", Value: t}
				}
			}
		})

		var powers []SensorPower
		if c.hasUnit {
			if out, err := c.session.execute("ioctl_read_msr", []uint64{winAMDMsrPkgEnergyStat}, 1); err == nil && len(out) == 1 {
				curr := uint32(out[0])
				if c.hasPrevE {
					elapsed := now.Sub(c.prevSampleAt).Seconds()
					if w, ok := decodeRAPLWatts(c.prevEnergy, curr, c.raplUnit, elapsed); ok {
						powers = append(powers, SensorPower{ID: "apu_ppt", Name: "APU PPT", Watts: w})
					}
				}
				c.prevEnergy = curr
				c.prevSampleAt = now
				c.hasPrevE = true
			}
		}
		return tempPtr, powers

	case "intel":
		var tempPtr *SensorTemp
		tjOut, tjErr := c.session.execute("ioctl_read_msr", []uint64{winIntelMsrTempTarget}, 1)
		thOut, thErr := c.session.execute("ioctl_read_msr", []uint64{winIntelMsrPkgTherm}, 1)
		if thErr == nil && len(thOut) == 1 {
			var tjRaw uint64
			if tjErr == nil && len(tjOut) == 1 {
				tjRaw = tjOut[0]
			}
			if t, ok := decodeIntelPkgTempC(tjRaw, thOut[0]); ok {
				tempPtr = &SensorTemp{ID: "cpu_pkg", Name: "CPU Pkg", Value: t}
			}
		}

		var powers []SensorPower
		if c.hasUnit {
			if out, err := c.session.execute("ioctl_read_msr", []uint64{winIntelMsrPkgEnergy}, 1); err == nil && len(out) == 1 {
				curr := uint32(out[0])
				if c.hasPrevE {
					elapsed := now.Sub(c.prevSampleAt).Seconds()
					if w, ok := decodeRAPLWatts(c.prevEnergy, curr, c.raplUnit, elapsed); ok {
						powers = append(powers, SensorPower{ID: "cpu_ppt", Name: "CPU PPT", Watts: w})
					}
				}
				c.prevEnergy = curr
				c.prevSampleAt = now
				c.hasPrevE = true
			}
		}
		return tempPtr, powers
	}
	return nil, nil
}

func (s *windowsITEState) init() {
	if s.probed {
		return
	}
	s.probed = true
	if len(pawnioModLpcIO) == 0 {
		return
	}

	sess, err := openPawnIOSession(pawnioModLpcIO)
	if err != nil {
		return
	}

	var found bool
	withWindowsNamedMutex([]string{`Global\Access_ISABUS.HTP.Method`, `Access_ISABUS.HTP.Method`}, 500, func() {
		slots := []struct {
			slot uint64
			port uint64
			key  [4]uint64
		}{
			{slot: 0, port: 0x2E, key: [4]uint64{0x87, 0x01, 0x55, 0x55}},
			{slot: 1, port: 0x4E, key: [4]uint64{0x87, 0x01, 0x55, 0xAA}},
		}
		for _, cfg := range slots {
			if _, err := sess.execute("ioctl_select_slot", []uint64{cfg.slot}, 0); err != nil {
				continue
			}
			for _, k := range cfg.key {
				_, _ = sess.execute("ioctl_pio_outb", []uint64{cfg.port, k}, 0)
			}
			idOut, err := sess.execute("ioctl_superio_inw", []uint64{0x20}, 1)
			if err != nil || len(idOut) != 1 {
				_, _ = sess.execute("ioctl_superio_outb", []uint64{0x02, 0x02}, 0)
				continue
			}
			chipID := uint16(idOut[0] & 0xFFFF)
			if !isSupportedITEChipID(chipID) {
				_, _ = sess.execute("ioctl_superio_outb", []uint64{0x02, 0x02}, 0)
				continue
			}
			if _, err := sess.execute("ioctl_find_bars", nil, 0); err != nil {
				_, _ = sess.execute("ioctl_superio_outb", []uint64{0x02, 0x02}, 0)
				continue
			}
			// Select LDN 0x04 (Environment Controller)
			_, _ = sess.execute("ioctl_superio_outb", []uint64{0x07, 0x04}, 0)
			enOut, err := sess.execute("ioctl_superio_inb", []uint64{0x30}, 1)
			barOut, err2 := sess.execute("ioctl_superio_inw", []uint64{0x60}, 1)
			// Always exit IT87 MB PnP configuration mode cleanly
			_, _ = sess.execute("ioctl_superio_outb", []uint64{0x02, 0x02}, 0)

			if err != nil || err2 != nil || len(enOut) != 1 || len(barOut) != 1 {
				continue
			}
			if enOut[0]&0x01 == 0 {
				continue
			}
			baseAddr := barOut[0] & 0xFFF8
			if baseAddr < 0x100 {
				continue
			}
			s.slot = cfg.slot
			s.chipID = chipID
			s.ecAddrPort = baseAddr + 5
			s.ecDataPort = baseAddr + 6
			found = true
			break
		}
	})

	if !found {
		sess.close()
		return
	}
	s.session = sess
	s.supported = true
}

func (s *windowsITEState) readECByte(reg byte) (byte, bool) {
	if _, err := s.session.execute("ioctl_pio_outb", []uint64{s.ecAddrPort, uint64(reg)}, 0); err != nil {
		return 0, false
	}
	out, err := s.session.execute("ioctl_pio_inb", []uint64{s.ecDataPort}, 1)
	if err != nil || len(out) != 1 {
		return 0, false
	}
	return byte(out[0] & 0xFF), true
}

func (s *windowsITEState) sample() []SensorFan {
	s.init()
	if !s.supported || s.session == nil {
		return nil
	}

	// IT8613E / IT87xx standard 16-bit tachometer & extended PWM duty registers (matches Linux it87.c).
	fanLSB := [5]byte{0x0D, 0x0E, 0x0F, 0x80, 0x82}
	fanMSB := [5]byte{0x18, 0x19, 0x1A, 0x81, 0x83}
	pwmDutyReg := [5]byte{0x63, 0x6B, 0x73, 0x7B, 0xA3}

	var fans []SensorFan
	withWindowsNamedMutex([]string{`Global\Access_ISABUS.HTP.Method`, `Access_ISABUS.HTP.Method`}, 500, func() {
		for i := 0; i < 5; i++ {
			lsb, ok1 := s.readECByte(fanLSB[i])
			if !ok1 {
				continue
			}
			msb, ok2 := s.readECByte(fanMSB[i])
			if !ok2 {
				continue
			}
			rpm, ok := decodeITE16BitFanRPM(lsb, msb)
			if !ok {
				continue
			}
			idx := i + 1
			sf := SensorFan{
				ID:   fmt.Sprintf("fan%d", idx),
				Name: fmt.Sprintf("Fan %d", idx),
				RPM:  rpm,
			}
			if ctrlReg := itePWMCtrlReg(s.chipID, i); ctrlReg != 0 {
				if ctrl, ok := s.readECByte(ctrlReg); ok && isITEManualPWMMode(ctrl) {
					if duty, ok := s.readECByte(pwmDutyReg[i]); ok {
						pct := decodeITEPWMPct(duty)
						sf.PWM = &pct
					}
				}
			}
			fans = append(fans, sf)
		}
	})
	return fans
}
