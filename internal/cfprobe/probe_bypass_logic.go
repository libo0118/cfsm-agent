package cfprobe

import (
	"encoding/binary"
	"net"
	"sort"
	"strings"
)

const (
	probeIfTypeEthernet = 6
	probeIfTypeLoopback = 24
	probeIfTypeVirtual  = 53
	probeIfTypeWiFi     = 71
	probeIfTypeTunnel   = 131
	probeOperStatusUp   = 1
)

type probeAdapterInfo struct {
	IfIndex    uint32
	IfType     uint32
	OperStatus uint32
	Metric     uint32
	Name       string
	Desc       string
	IPv4s      []net.IP
	Gateways   []net.IP
	DNSServers []net.IP
}

type probeRouteInfo struct {
	DestIP  net.IP
	MaskIP  net.IP
	IfIndex uint32
}

type probeBypassTarget struct {
	Active     bool
	IfIndex    uint32
	LocalIP    net.IP
	DNSServers []string
}

var defaultBypassFallbackDNS = []string{
	"223.5.5.5",
	"119.29.29.29",
	"1.1.1.1",
}

// isFakeIPv4 reports whether ip lies in RFC 2544 benchmark space (198.18.0.0/15),
// which Clash / Mihomo / Sing-box / Bettbox use for TUN Fake-IP pools.
func isFakeIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func isFakeIPString(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	return ip != nil && isFakeIPv4(ip)
}

func isUsablePhysicalIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsUnspecified() || v4.IsLoopback() || v4.IsLinkLocalUnicast() || v4.IsMulticast() || isFakeIPv4(v4) {
		return false
	}
	return true
}

func isVirtualOrTunnelAdapter(a probeAdapterInfo) bool {
	if a.IfType == probeIfTypeVirtual || a.IfType == probeIfTypeTunnel || a.IfType == probeIfTypeLoopback {
		return true
	}
	combined := strings.ToLower(a.Name + " " + a.Desc)
	keywords := []string{
		"wintun",
		"meta tunnel",
		"bettbox",
		"clash",
		"mihomo",
		"flclash",
		"sing-box",
		"singbox",
		"tap-windows",
		"wireguard",
		"tailscale",
		"zerotier",
		"easytier",
		"vethernet",
		"vmware virtual",
		"virtualbox host-only",
		"bluetooth",
		" tunnel",
		"utun",
	}
	for _, kw := range keywords {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}

// isBroadPublicIPv4Route reports whether an IPv4 route captures broad public
// address space (prefix /0../8, e.g. 0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1,
// 0.0.0.0/5, 64.0.0.0/3) while excluding pure private/loopback/multicast nets
// such as EasyTier's 10.0.0.0/8.
func isBroadPublicIPv4Route(r probeRouteInfo) bool {
	dest := r.DestIP.To4()
	mask := r.MaskIP.To4()
	if dest == nil || mask == nil {
		return false
	}
	ones, bits := net.IPMask(mask).Size()
	if bits != 32 || ones > 8 {
		return false
	}
	if ones == 8 {
		// Exclude 10.0.0.0/8 (RFC1918), 127.0.0.0/8 (loopback), 0.0.0.0/8, 224+/4
		if dest[0] == 0 || dest[0] == 10 || dest[0] == 127 || dest[0] >= 224 {
			return false
		}
	}
	if ones >= 4 && dest[0] >= 224 {
		// 224.0.0.0/4 multicast / 240.0.0.0/4 reserved; keep 224.0.0.0/3 only when ones < 4
		return false
	}
	return true
}

func selectWindowsTunBypass(adapters []probeAdapterInfo, routes []probeRouteInfo) probeBypassTarget {
	virtualUpIfs := make(map[uint32]bool)
	tunActive := false

	for _, a := range adapters {
		if a.OperStatus != probeOperStatusUp {
			continue
		}
		if isVirtualOrTunnelAdapter(a) {
			virtualUpIfs[a.IfIndex] = true
			for _, ip := range a.IPv4s {
				if isFakeIPv4(ip) {
					tunActive = true
				}
			}
		}
	}

	if !tunActive && len(virtualUpIfs) > 0 {
		for _, r := range routes {
			if virtualUpIfs[r.IfIndex] && isBroadPublicIPv4Route(r) {
				tunActive = true
				break
			}
		}
	}

	if !tunActive {
		return probeBypassTarget{}
	}

	type candidate struct {
		adapter probeAdapterInfo
		ip      net.IP
		gws     []net.IP
	}
	var candidates []candidate

	for _, a := range adapters {
		if a.OperStatus != probeOperStatusUp || isVirtualOrTunnelAdapter(a) {
			continue
		}
		if a.IfType != probeIfTypeEthernet && a.IfType != probeIfTypeWiFi {
			continue
		}
		var localIP net.IP
		for _, ip := range a.IPv4s {
			if isUsablePhysicalIPv4(ip) {
				localIP = ip.To4()
				break
			}
		}
		if localIP == nil {
			continue
		}
		var gws []net.IP
		for _, gw := range a.Gateways {
			if isUsablePhysicalIPv4(gw) {
				gws = append(gws, gw.To4())
			}
		}
		if len(gws) == 0 {
			continue
		}
		candidates = append(candidates, candidate{adapter: a, ip: localIP, gws: gws})
	}

	if len(candidates) == 0 {
		return probeBypassTarget{}
	}

	sort.Slice(candidates, func(i, j int) bool {
		ci, cj := candidates[i], candidates[j]
		if ci.adapter.Metric != cj.adapter.Metric {
			return ci.adapter.Metric < cj.adapter.Metric
		}
		if ci.adapter.IfType != cj.adapter.IfType {
			return ci.adapter.IfType == probeIfTypeEthernet
		}
		return ci.adapter.IfIndex < cj.adapter.IfIndex
	})

	best := candidates[0]
	seenDNS := map[string]bool{}
	var dnsServers []string
	addDNS := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seenDNS[s] {
			return
		}
		seenDNS[s] = true
		dnsServers = append(dnsServers, s)
	}

	for _, dnsIP := range best.adapter.DNSServers {
		if isUsablePhysicalIPv4(dnsIP) {
			addDNS(dnsIP.To4().String())
		}
	}
	for _, gw := range best.gws {
		addDNS(gw.String())
	}
	for _, fb := range defaultBypassFallbackDNS {
		addDNS(fb)
	}

	return probeBypassTarget{
		Active:     true,
		IfIndex:    best.adapter.IfIndex,
		LocalIP:    best.ip,
		DNSServers: dnsServers,
	}
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// extractICMPv4Reply strips an optional raw IPv4 header (returned by Windows
// ip4:icmp raw sockets) and returns the ICMP payload when valid.
func extractICMPv4Reply(raw []byte) ([]byte, bool) {
	payload := raw
	if len(payload) >= 20 && (payload[0]>>4) == 4 {
		ihl := int(payload[0]&0x0f) * 4
		if ihl < 20 || len(payload) < ihl+8 {
			return nil, false
		}
		payload = payload[ihl:]
	}
	if len(payload) < 8 {
		return nil, false
	}
	return payload, true
}
