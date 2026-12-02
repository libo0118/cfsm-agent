//go:build windows

package cfprobe

import (
	"testing"
	"unsafe"
)

func TestWindowsNativeStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(windowsMemoryStatusEx{}); got != 64 {
		t.Fatalf("sizeof(windowsMemoryStatusEx) = %d, want 64", got)
	}
	if got := unsafe.Sizeof(windowsSystemTimeOfDayInfo{}); got != 48 {
		t.Fatalf("sizeof(windowsSystemTimeOfDayInfo) = %d, want 48", got)
	}
	if got := unsafe.Sizeof(windowsMibIfRow2{}); got != 1352 {
		t.Fatalf("sizeof(windowsMibIfRow2) = %d, want 1352", got)
	}
	var row windowsMibIfRow2
	if got := unsafe.Offsetof(row.Alias); got != 0x001C {
		t.Fatalf("offsetof(Alias) = 0x%X, want 0x001C", got)
	}
	if got := unsafe.Offsetof(row.Type); got != 0x0468 {
		t.Fatalf("offsetof(Type) = 0x%X, want 0x0468", got)
	}
	if got := unsafe.Offsetof(row.InterfaceAndOperStatusFlags); got != 0x0480 {
		t.Fatalf("offsetof(InterfaceAndOperStatusFlags) = 0x%X, want 0x0480", got)
	}
	if got := unsafe.Offsetof(row.OperStatus); got != 0x0484 {
		t.Fatalf("offsetof(OperStatus) = 0x%X, want 0x0484", got)
	}
	if got := unsafe.Offsetof(row.TransmitLinkSpeed); got != 0x04A8 {
		t.Fatalf("offsetof(TransmitLinkSpeed) = 0x%X, want 0x04A8", got)
	}
	if got := unsafe.Offsetof(row.InOctets); got != 0x04B8 {
		t.Fatalf("offsetof(InOctets) = 0x%X, want 0x04B8", got)
	}
	if got := unsafe.Offsetof(row.OutOctets); got != 0x0500 {
		t.Fatalf("offsetof(OutOctets) = 0x%X, want 0x0500", got)
	}
	var table windowsMibIfTable2
	if got := unsafe.Offsetof(table.Table); got != 8 {
		t.Fatalf("offsetof(Table) = %d, want 8", got)
	}
}

func TestSumWindowsNetAdaptersFiltersLightweightAndPseudoAdapters(t *testing.T) {
	adapters := []windowsNetAdapter{
		{
			Name:       "Ethernet",
			Type:       6,
			Flags:      windowsIfFlagHardware | windowsIfFlagConnector,
			OperStatus: windowsIfOperStatusUp,
			RX:         1000,
			TX:         2000,
		},
		{
			// NDIS QoS/WFP lightweight filter on top of Ethernet: must never double-count.
			Name:       "Ethernet",
			Type:       6,
			Flags:      windowsIfFlagFilter | windowsIfFlagConnector,
			OperStatus: windowsIfOperStatusUp,
			RX:         1000,
			TX:         2000,
		},
		{
			Name:       "Loopback Pseudo-Interface 1",
			Type:       windowsIfTypeLoopback,
			Flags:      windowsIfFlagConnector,
			OperStatus: windowsIfOperStatusUp,
			RX:         9999,
			TX:         9999,
		},
		{
			Name:       "WAN Miniport (IP)",
			Type:       1,
			Flags:      0,
			OperStatus: windowsIfOperStatusUp,
			RX:         500,
			TX:         500,
		},
		{
			Name:       "Teredo Tunneling Pseudo-Interface",
			Type:       windowsIfTypeTunnel,
			Flags:      windowsIfFlagConnector,
			OperStatus: windowsIfOperStatusUp,
			RX:         700,
			TX:         700,
		},
	}

	got, err := sumWindowsNetAdapters(adapters, nil)
	if err != nil {
		t.Fatalf("sumWindowsNetAdapters auto failed: %v", err)
	}
	if got != (NetBytes{RX: 1000, TX: 2000}) {
		t.Fatalf("auto total = %+v, want {RX:1000 TX:2000}", got)
	}

	got, err = sumWindowsNetAdapters(adapters, splitInterfaceSet("ethernet"))
	if err != nil {
		t.Fatalf("sumWindowsNetAdapters explicit failed: %v", err)
	}
	if got != (NetBytes{RX: 1000, TX: 2000}) {
		t.Fatalf("explicit total = %+v, want {RX:1000 TX:2000}", got)
	}

	if _, err := sumWindowsNetAdapters(adapters, splitInterfaceSet("nonexistent")); err == nil {
		t.Fatal("expected error for missing interface")
	}
}

func TestWindowsNativeMetricsLive(t *testing.T) {
	totalMB, usedMB := windowsMemoryMB()
	if totalMB == 0 || usedMB > totalMB {
		t.Fatalf("invalid windowsMemoryMB: total=%d used=%d", totalMB, usedMB)
	}
	diskTotal, diskUsed := windowsDiskUsage()
	if diskTotal == 0 || diskUsed > diskTotal {
		t.Fatalf("invalid windowsDiskUsage: total=%d used=%d", diskTotal, diskUsed)
	}
	bootMS := windowsBootTimeMS()
	if bootMS <= 0 {
		t.Fatalf("invalid windowsBootTimeMS: %d", bootMS)
	}
	procs := windowsProcessCount()
	if procs <= 0 {
		t.Fatalf("invalid windowsProcessCount: %d", procs)
	}
	tcp := windowsConnCount("TCP")
	udp := windowsConnCount("UDP")
	if tcp < 0 || udp < 0 {
		t.Fatalf("invalid conn counts: tcp=%d udp=%d", tcp, udp)
	}
	netBytes, err := readNetBytes("")
	if err != nil {
		t.Fatalf("readNetBytes failed: %v", err)
	}
	t.Logf("live metrics: mem=%d/%dMiB disk=%d/%dMiB bootMS=%d procs=%d tcp=%d udp=%d net=%+v",
		usedMB, totalMB, diskUsed, diskTotal, bootMS, procs, tcp, udp, netBytes)
}
