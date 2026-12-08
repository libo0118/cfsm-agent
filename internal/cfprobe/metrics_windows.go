//go:build windows

package cfprobe

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	gopsutilCPU "github.com/shirou/gopsutil/v4/cpu"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modKernel32              = windows.NewLazySystemDLL("kernel32.dll")
	modNtdll                 = windows.NewLazySystemDLL("ntdll.dll")
	modIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGlobalMemoryStatusEx = modKernel32.NewProc("GlobalMemoryStatusEx")
	procGetLogicalDrives     = modKernel32.NewProc("GetLogicalDrives")
	procGetTickCount64       = modKernel32.NewProc("GetTickCount64")
	procNtQuerySystemInfo    = modNtdll.NewProc("NtQuerySystemInformation")
	procGetIfTable2          = modIphlpapi.NewProc("GetIfTable2")
	procFreeMibTable         = modIphlpapi.NewProc("FreeMibTable")
	procGetExtendedTcpTable  = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable  = modIphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	windowsIfMaxStringSize         = 256
	windowsIfMaxPhysAddressLen     = 32
	windowsIfTypeLoopback          = 24
	windowsIfTypeTunnel            = 131
	windowsIfFlagHardware          = 1 << 0
	windowsIfFlagFilter            = 1 << 1
	windowsIfFlagConnector         = 1 << 2
	windowsIfOperStatusUp          = 1
	windowsSystemTimeOfDayInfoID   = 3
	windowsFiletimeUnixEpochOffset = int64(116444736000000000)
	windowsAFInet                  = 2
	windowsAFInet6                 = 23
	windowsTCPTableBasicAll        = 2
	windowsUDPTableBasic           = 0
	windowsErrInsufficientBuf      = 122
)

type windowsMemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

type windowsSystemTimeOfDayInfo struct {
	BootTime      int64
	CurrentTime   int64
	TimeZoneBias  int64
	TimeZoneID    uint32
	Reserved      uint32
	BootTimeBias  uint64
	SleepTimeBias uint64
}

type windowsMibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [windowsIfMaxStringSize + 1]uint16
	Description                 [windowsIfMaxStringSize + 1]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [windowsIfMaxPhysAddressLen]byte
	PermanentPhysicalAddress    [windowsIfMaxPhysAddressLen]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  int32
	MediaType                   int32
	PhysicalMediumType          int32
	AccessType                  int32
	DirectionType               int32
	InterfaceAndOperStatusFlags uint8
	_                           [3]byte
	OperStatus                  int32
	AdminStatus                 int32
	MediaConnectState           int32
	NetworkGuid                 [16]byte
	ConnectionType              int32
	_                           uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type windowsMibIfTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]windowsMibIfRow2
}

type windowsNetAdapter struct {
	Name        string
	Description string
	Type        uint32
	Flags       uint8
	OperStatus  int32
	RX          uint64
	TX          uint64
}

func readCPUPercent() (float64, bool) {
	percentages, err := gopsutilCPU.Percent(0, false)
	if err != nil || len(percentages) == 0 {
		return 0, false
	}
	return percentages[0], true
}

func collectBasicStats() BasicStats {
	total, used := windowsMemoryMB()
	diskTotal, diskUsed := windowsDiskUsage()
	return BasicStats{
		MemTotalMB:  total,
		MemUsedMB:   used,
		SwapTotalMB: 0,
		SwapUsedMB:  0,
		DiskTotalMB: diskTotal,
		DiskUsedMB:  diskUsed,
		LoadAvg:     "0 0 0",
		BootTimeMS:  windowsBootTimeMS(),
		OSName:      windowsOSName(),
		Arch:        nativeArch(),
		Kernel:      windowsKernelVersion(),
		CPUInfo:     windowsCPUInfo(),
		CPUCores:    runtime.NumCPU(),
		GPUInfo:     windowsGPUInfo(),
		SensorsInfo: readSensorsInfo(),
		Processes:   windowsProcessCount(),
		TCPConn:     windowsConnCount("TCP"),
		UDPConn:     windowsConnCount("UDP"),
	}
}

func readMemoryStats() (MemoryStats, bool) {
	total, used := windowsMemoryMB()
	if total == 0 {
		return MemoryStats{}, false
	}
	return MemoryStats{MemTotalMB: total, MemUsedMB: used}, true
}

func readNetBytes(ifaces string) (NetBytes, error) {
	adapters, err := listWindowsNetAdapters()
	if err != nil {
		return NetBytes{}, err
	}
	return sumWindowsNetAdapters(adapters, splitInterfaceSet(ifaces))
}

func listWindowsNetAdapters() ([]windowsNetAdapter, error) {
	var table *windowsMibIfTable2
	ret, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&table)))
	if ret != 0 {
		return nil, fmt.Errorf("GetIfTable2 failed: %w", windows.Errno(ret))
	}
	if table == nil {
		return nil, fmt.Errorf("GetIfTable2 returned nil table")
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))

	count := int(table.NumEntries)
	if count == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], count)
	adapters := make([]windowsNetAdapter, 0, count)
	for i := range rows {
		row := &rows[i]
		adapters = append(adapters, windowsNetAdapter{
			Name:        strings.TrimSpace(windows.UTF16ToString(row.Alias[:])),
			Description: strings.TrimSpace(windows.UTF16ToString(row.Description[:])),
			Type:        row.Type,
			Flags:       row.InterfaceAndOperStatusFlags,
			OperStatus:  row.OperStatus,
			RX:          row.InOctets,
			TX:          row.OutOctets,
		})
	}
	return adapters, nil
}

func sumWindowsNetAdapters(adapters []windowsNetAdapter, wanted map[string]bool) (NetBytes, error) {
	var total NetBytes
	matched := 0

	if len(wanted) > 0 {
		for _, a := range adapters {
			if !isWindowsSelectableAdapter(a) || !matchesWindowsInterfaceSet(a.Name, wanted) {
				continue
			}
			total.RX += a.RX
			total.TX += a.TX
			matched++
		}
		if matched == 0 {
			return NetBytes{}, fmt.Errorf("no matching network interfaces")
		}
		return total, nil
	}

	for _, a := range adapters {
		if !isWindowsAutoNetAdapter(a) {
			continue
		}
		total.RX += a.RX
		total.TX += a.TX
		matched++
	}
	if matched > 0 {
		return total, nil
	}

	// Fallback for environments where adapters do not expose hardware/connector flags.
	for _, a := range adapters {
		if !isWindowsFallbackNetAdapter(a) {
			continue
		}
		total.RX += a.RX
		total.TX += a.TX
		matched++
	}
	if matched == 0 {
		return NetBytes{}, fmt.Errorf("no matching network interfaces")
	}
	return total, nil
}

func isWindowsSelectableAdapter(a windowsNetAdapter) bool {
	if a.Name == "" {
		return false
	}
	// Never count NDIS lightweight filter layers (QoS/WFP); they duplicate underlying NIC counters.
	return a.Flags&windowsIfFlagFilter == 0
}

func isWindowsAutoNetAdapter(a windowsNetAdapter) bool {
	if !isWindowsSelectableAdapter(a) {
		return false
	}
	if a.Type == windowsIfTypeLoopback || a.Type == windowsIfTypeTunnel {
		return false
	}
	if a.Flags&(windowsIfFlagHardware|windowsIfFlagConnector) == 0 {
		return false
	}
	return !isExcludedNetInterface(strings.ToLower(a.Name))
}

func isWindowsFallbackNetAdapter(a windowsNetAdapter) bool {
	if !isWindowsSelectableAdapter(a) {
		return false
	}
	if a.Type == windowsIfTypeLoopback || a.Type == windowsIfTypeTunnel {
		return false
	}
	if a.OperStatus != windowsIfOperStatusUp {
		return false
	}
	return !isExcludedNetInterface(strings.ToLower(a.Name))
}

func matchesWindowsInterfaceSet(name string, wanted map[string]bool) bool {
	for pattern := range wanted {
		if pattern == name || strings.EqualFold(pattern, name) {
			return true
		}
		if matched, err := filepath.Match(pattern, name); err == nil && matched {
			return true
		}
	}
	return false
}

func readDiskIOCounters(_ []DiskDeviceRef) DiskIOCounters {
	return DiskIOCounters{}
}

func windowsOSName() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Microsoft Windows"
	}
	defer key.Close()

	productName, _, err := key.GetStringValue("ProductName")
	if err != nil || strings.TrimSpace(productName) == "" {
		return "Microsoft Windows"
	}
	productName = strings.TrimSpace(productName)
	if strings.Contains(productName, "Server") || strings.Contains(productName, "Windows 11") {
		return productName
	}
	if build, ok := windowsCurrentBuild(key); ok && build >= 22000 && strings.Contains(productName, "Windows 10") {
		return strings.Replace(productName, "Windows 10", "Windows 11", 1)
	}
	return productName
}

func windowsKernelVersion() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer key.Close()

	build, _ := windowsCurrentBuildString(key)
	major, _, majorErr := key.GetIntegerValue("CurrentMajorVersionNumber")
	minor, _, minorErr := key.GetIntegerValue("CurrentMinorVersionNumber")
	version := ""
	if majorErr == nil && minorErr == nil && build != "" {
		version = fmt.Sprintf("%d.%d.%s", major, minor, build)
	} else {
		version, _, _ = key.GetStringValue("CurrentVersion")
		if version != "" && build != "" && !strings.HasSuffix(version, "."+build) {
			version += "." + build
		}
	}
	if version == "" {
		version = firstNonEmpty(build, "Windows")
	}
	if ubr, _, err := key.GetIntegerValue("UBR"); err == nil {
		return version + "." + strconv.FormatUint(ubr, 10)
	}
	return version
}

func windowsCPUInfo() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE)
	if err == nil {
		defer key.Close()
		name, _, err := key.GetStringValue("ProcessorNameString")
		if err == nil && strings.TrimSpace(name) != "" {
			return strings.TrimSpace(name)
		}
	}
	return nativeArch()
}

func windowsCurrentBuild(key registry.Key) (int, bool) {
	raw, ok := windowsCurrentBuildString(key)
	if !ok {
		return 0, false
	}
	build, err := strconv.Atoi(raw)
	return build, err == nil
}

func windowsCurrentBuildString(key registry.Key) (string, bool) {
	for _, valueName := range []string{"CurrentBuildNumber", "CurrentBuild"} {
		value, _, err := key.GetStringValue(valueName)
		if err == nil && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

func windowsMemoryMB() (uint64, uint64) {
	var status windowsMemoryStatusEx
	status.Length = uint32(unsafe.Sizeof(status))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if r1 == 0 || status.TotalPhys == 0 {
		return 0, 0
	}
	totalMB := status.TotalPhys / bytesPerMiB
	if status.TotalPhys < status.AvailPhys {
		return totalMB, 0
	}
	return totalMB, (status.TotalPhys - status.AvailPhys) / bytesPerMiB
}

func windowsDiskUsage() (uint64, uint64) {
	r1, _, _ := procGetLogicalDrives.Call()
	mask := uint32(r1)
	if mask == 0 {
		return 0, 0
	}
	var total, used uint64
	for i := range 26 {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string([]byte{'A' + byte(i), ':', '\\'})
		rootPtr, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		if windows.GetDriveType(rootPtr) != windows.DRIVE_FIXED {
			continue
		}
		var freeAvail, totalBytes, totalFree uint64
		if err := windows.GetDiskFreeSpaceEx(rootPtr, &freeAvail, &totalBytes, &totalFree); err != nil {
			continue
		}
		sizeMB := totalBytes / bytesPerMiB
		freeMB := totalFree / bytesPerMiB
		if sizeMB >= freeMB {
			total += sizeMB
			used += sizeMB - freeMB
		}
	}
	return total, used
}

func windowsBootTimeMS() int64 {
	var info windowsSystemTimeOfDayInfo
	status, _, _ := procNtQuerySystemInfo.Call(
		uintptr(windowsSystemTimeOfDayInfoID),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		0,
	)
	if status == 0 && info.BootTime > windowsFiletimeUnixEpochOffset {
		return (info.BootTime - windowsFiletimeUnixEpochOffset) / 10000
	}
	if uptimeMS := windowsTickCount64(); uptimeMS > 0 {
		return time.Now().UnixMilli() - int64(uptimeMS)
	}
	return time.Now().UnixMilli()
}

func windowsTickCount64() uint64 {
	r1, r2, _ := procGetTickCount64.Call()
	if unsafe.Sizeof(uintptr(0)) == 4 {
		return uint64(r2)<<32 | uint64(r1)
	}
	return uint64(r1)
}

func windowsProcessCount() int {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return 0
	}
	count := 1
	for {
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
		count++
	}
	return count
}

func windowsConnCount(kind string) int {
	switch strings.ToUpper(strings.TrimSpace(kind)) {
	case "TCP":
		return windowsExtendedTableCount(procGetExtendedTcpTable, windowsAFInet, windowsTCPTableBasicAll) +
			windowsExtendedTableCount(procGetExtendedTcpTable, windowsAFInet6, windowsTCPTableBasicAll)
	case "UDP":
		return windowsExtendedTableCount(procGetExtendedUdpTable, windowsAFInet, windowsUDPTableBasic) +
			windowsExtendedTableCount(procGetExtendedUdpTable, windowsAFInet6, windowsUDPTableBasic)
	default:
		return 0
	}
}

func windowsExtendedTableCount(proc *windows.LazyProc, af, tableClass uint32) int {
	var size uint32
	for range 3 {
		var buf []byte
		var bufPtr uintptr
		if size > 0 {
			buf = make([]byte, size)
			bufPtr = uintptr(unsafe.Pointer(&buf[0]))
		}
		ret, _, _ := proc.Call(
			bufPtr,
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tableClass),
			0,
		)
		if ret == 0 {
			if len(buf) < 4 {
				return 0
			}
			return int(binary.LittleEndian.Uint32(buf[:4]))
		}
		if ret != windowsErrInsufficientBuf || size == 0 {
			return 0
		}
	}
	return 0
}
