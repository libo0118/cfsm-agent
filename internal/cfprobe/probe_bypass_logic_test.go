package cfprobe

import (
	"context"
	"net"
	"testing"
)

func TestSelectWindowsTunBypassBettboxFakeIPAndEasyTier(t *testing.T) {
	adapters := []probeAdapterInfo{
		{
			IfIndex:    50,
			IfType:     probeIfTypeVirtual,
			OperStatus: probeOperStatusUp,
			Metric:     0,
			Name:       "Bettbox",
			Desc:       "Meta Tunnel",
			IPv4s:      []net.IP{net.ParseIP("198.18.0.1")},
			DNSServers: []net.IP{net.ParseIP("198.18.0.2")},
		},
		{
			IfIndex:    5,
			IfType:     probeIfTypeVirtual,
			OperStatus: probeOperStatusUp,
			Metric:     5,
			Name:       "et_8_rkso",
			Desc:       "et_8_rkso Tunnel",
			IPv4s:      []net.IP{net.ParseIP("10.66.66.101")},
		},
		{
			IfIndex:    19,
			IfType:     probeIfTypeWiFi,
			OperStatus: 2, // Down
			Metric:     30,
			Name:       "WLAN",
			Desc:       "MediaTek Wi-Fi 7",
			IPv4s:      []net.IP{net.ParseIP("192.168.6.183")},
			Gateways:   []net.IP{net.ParseIP("192.168.6.1")},
			DNSServers: []net.IP{net.ParseIP("192.168.6.1")},
		},
		{
			IfIndex:    18,
			IfType:     probeIfTypeEthernet,
			OperStatus: probeOperStatusUp,
			Metric:     30,
			Name:       "以太网 2",
			Desc:       "Intel(R) Ethernet Controller I226-V #2",
			IPv4s:      []net.IP{net.ParseIP("192.168.6.101")},
			Gateways:   []net.IP{net.ParseIP("192.168.6.1")},
			DNSServers: []net.IP{net.ParseIP("192.168.6.1")},
		},
	}

	got := selectWindowsTunBypass(adapters, nil)
	if !got.Active {
		t.Fatal("expected bypass active when Bettbox Fake-IP TUN is up")
	}
	if got.IfIndex != 18 {
		t.Fatalf("IfIndex = %d, want 18", got.IfIndex)
	}
	if got.LocalIP.String() != "192.168.6.101" {
		t.Fatalf("LocalIP = %v, want 192.168.6.101", got.LocalIP)
	}
	if len(got.DNSServers) < 2 || got.DNSServers[0] != "192.168.6.1" || got.DNSServers[1] != "223.5.5.5" {
		t.Fatalf("DNSServers = %v, want [192.168.6.1 223.5.5.5 ...]", got.DNSServers)
	}
}

func TestSelectWindowsTunBypassRedirHostRouteOnly(t *testing.T) {
	adapters := []probeAdapterInfo{
		{
			IfIndex:    40,
			IfType:     probeIfTypeVirtual,
			OperStatus: probeOperStatusUp,
			Metric:     0,
			Name:       "Clash",
			Desc:       "Wintun Userspace Tunnel",
			IPv4s:      []net.IP{net.ParseIP("172.19.0.1")},
		},
		{
			IfIndex:    12,
			IfType:     probeIfTypeEthernet,
			OperStatus: probeOperStatusUp,
			Metric:     25,
			Name:       "Ethernet",
			Desc:       "Intel Ethernet",
			IPv4s:      []net.IP{net.ParseIP("192.168.1.50")},
			Gateways:   []net.IP{net.ParseIP("192.168.1.1")},
			DNSServers: []net.IP{net.ParseIP("198.18.0.2"), net.ParseIP("192.168.1.1")},
		},
	}
	routes := []probeRouteInfo{
		{DestIP: net.ParseIP("0.0.0.0"), MaskIP: net.ParseIP("128.0.0.0"), IfIndex: 40},
		{DestIP: net.ParseIP("128.0.0.0"), MaskIP: net.ParseIP("128.0.0.0"), IfIndex: 40},
	}

	got := selectWindowsTunBypass(adapters, routes)
	if !got.Active || got.IfIndex != 12 {
		t.Fatalf("got = %+v, want Active=true IfIndex=12", got)
	}
	if got.DNSServers[0] != "192.168.1.1" {
		t.Fatalf("expected fake-ip DNS filtered out, got DNSServers=%v", got.DNSServers)
	}
}

func TestSelectWindowsTunBypassInactiveWithOnlyEasyTierOrNormalVM(t *testing.T) {
	adapters := []probeAdapterInfo{
		{
			IfIndex:    5,
			IfType:     probeIfTypeVirtual,
			OperStatus: probeOperStatusUp,
			Metric:     5,
			Name:       "et_8_rkso",
			Desc:       "et_8_rkso Tunnel",
			IPv4s:      []net.IP{net.ParseIP("10.66.66.101")},
		},
		{
			IfIndex:    18,
			IfType:     probeIfTypeEthernet,
			OperStatus: probeOperStatusUp,
			Metric:     30,
			Name:       "Ethernet",
			Desc:       "Microsoft Hyper-V Network Adapter",
			IPv4s:      []net.IP{net.ParseIP("192.168.10.104")},
			Gateways:   []net.IP{net.ParseIP("192.168.10.252")},
			DNSServers: []net.IP{net.ParseIP("192.168.10.252")},
		},
	}
	routes := []probeRouteInfo{
		{DestIP: net.ParseIP("10.0.0.0"), MaskIP: net.ParseIP("255.0.0.0"), IfIndex: 5},
		{DestIP: net.ParseIP("0.0.0.0"), MaskIP: net.ParseIP("0.0.0.0"), IfIndex: 18},
	}

	got := selectWindowsTunBypass(adapters, routes)
	if got.Active {
		t.Fatalf("expected bypass inactive when only private overlay VPN exists, got %+v", got)
	}
}

func TestSelectWindowsTunBypassPrefersLowestMetricThenEthernet(t *testing.T) {
	adapters := []probeAdapterInfo{
		{
			IfIndex:    50,
			IfType:     probeIfTypeVirtual,
			OperStatus: probeOperStatusUp,
			Name:       "Bettbox",
			IPv4s:      []net.IP{net.ParseIP("198.18.0.1")},
		},
		{
			IfIndex:    10,
			IfType:     probeIfTypeWiFi,
			OperStatus: probeOperStatusUp,
			Metric:     25,
			Name:       "WLAN",
			Desc:       "Wi-Fi 7",
			IPv4s:      []net.IP{net.ParseIP("192.168.6.20")},
			Gateways:   []net.IP{net.ParseIP("192.168.6.1")},
		},
		{
			IfIndex:    18,
			IfType:     probeIfTypeEthernet,
			OperStatus: probeOperStatusUp,
			Metric:     25,
			Name:       "Ethernet",
			Desc:       "Intel I226-V",
			IPv4s:      []net.IP{net.ParseIP("192.168.6.101")},
			Gateways:   []net.IP{net.ParseIP("192.168.6.1")},
		},
	}

	got := selectWindowsTunBypass(adapters, nil)
	if !got.Active || got.IfIndex != 18 {
		t.Fatalf("expected Ethernet tie-breaker IfIndex=18, got %+v", got)
	}
}

func TestResolveFirstIPDoesNotCacheFakeIP(t *testing.T) {
	resetDNSCacheForTest(t)
	calls := 0
	lookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			return []net.IPAddr{{IP: net.ParseIP("198.18.0.157")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("14.22.119.35")}}, nil
	}

	first, err := resolveFirstIP(context.Background(), "gd-ct.example.com")
	if err != nil || first != "198.18.0.157" {
		t.Fatalf("first = %q, err=%v", first, err)
	}
	second, err := resolveFirstIP(context.Background(), "gd-ct.example.com")
	if err != nil || second != "14.22.119.35" {
		t.Fatalf("second = %q, err=%v; fake IP should not have been cached", second, err)
	}
	if calls != 2 {
		t.Fatalf("calls = %d, want 2", calls)
	}
}

func TestExtractICMPv4ReplyAndChecksum(t *testing.T) {
	icmp := []byte{8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, 'o', 'k'}
	cs := icmpChecksum(icmp)
	icmp[2] = byte(cs >> 8)
	icmp[3] = byte(cs)
	if icmpChecksum(icmp) != 0 {
		t.Fatalf("expected valid RFC 792 checksum verification == 0, got %x", icmpChecksum(icmp))
	}

	reply := []byte{0, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, 'o', 'k'}
	p, ok := extractICMPv4Reply(reply)
	if !ok || len(p) != len(reply) || p[0] != 0 {
		t.Fatalf("raw icmp reply failed: ok=%v p=%x", ok, p)
	}

	withIPHdr := append([]byte{
		0x45, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01,
		0x00, 0x00, 14, 22, 119, 35, 192, 168, 6, 101,
	}, reply...)
	p2, ok2 := extractICMPv4Reply(withIPHdr)
	if !ok2 || len(p2) != len(reply) || p2[4] != 0x12 || p2[5] != 0x34 {
		t.Fatalf("ipv4-prefixed reply failed: ok=%v p=%x", ok2, p2)
	}
}
