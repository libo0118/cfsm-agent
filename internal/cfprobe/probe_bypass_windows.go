//go:build windows

package cfprobe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowsIPUnicastIf      = 31
	windowsBypassCacheTTL   = 30 * time.Second
	windowsICMPPayloadMagic = "cf-probe-icmp"
)

var (
	procGetIpForwardTable = modIphlpapi.NewProc("GetIpForwardTable")

	windowsBypassMu     sync.Mutex
	windowsBypassCached probeBypassTarget
	windowsBypassExpiry time.Time
	windowsICMPSeq      atomic.Uint32
)

type windowsMibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

func invalidateWindowsTunBypassCache() {
	windowsBypassMu.Lock()
	windowsBypassExpiry = time.Time{}
	windowsBypassMu.Unlock()
}

func getWindowsTunBypass() probeBypassTarget {
	now := time.Now()
	windowsBypassMu.Lock()
	if now.Before(windowsBypassExpiry) {
		target := windowsBypassCached
		windowsBypassMu.Unlock()
		return target
	}
	windowsBypassMu.Unlock()

	adapters, err := readWindowsAdapters()
	if err != nil {
		return probeBypassTarget{}
	}
	routes, _ := readWindowsIPv4Routes()
	target := selectWindowsTunBypass(adapters, routes)

	windowsBypassMu.Lock()
	windowsBypassCached = target
	windowsBypassExpiry = time.Now().Add(windowsBypassCacheTTL)
	windowsBypassMu.Unlock()
	return target
}

func readWindowsAdapters() ([]probeAdapterInfo, error) {
	size := uint32(32768)
	buf := make([]byte, size)
	flags := uint32(windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS)
	for attempt := 0; attempt < 4; attempt++ {
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			flags,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&size,
		)
		if err == nil {
			break
		}
		if err == windows.ERROR_BUFFER_OVERFLOW && size > 0 {
			buf = make([]byte, size)
			continue
		}
		return nil, err
	}

	var result []probeAdapterInfo
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		info := probeAdapterInfo{
			IfIndex:    aa.IfIndex,
			IfType:     aa.IfType,
			OperStatus: aa.OperStatus,
			Metric:     aa.Ipv4Metric,
			Name:       windows.UTF16PtrToString(aa.FriendlyName),
			Desc:       windows.UTF16PtrToString(aa.Description),
		}
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip := ua.Address.IP(); ip != nil && ip.To4() != nil {
				info.IPv4s = append(info.IPv4s, append(net.IP(nil), ip.To4()...))
			}
		}
		for ga := aa.FirstGatewayAddress; ga != nil; ga = ga.Next {
			if ip := ga.Address.IP(); ip != nil && ip.To4() != nil {
				info.Gateways = append(info.Gateways, append(net.IP(nil), ip.To4()...))
			}
		}
		for da := aa.FirstDnsServerAddress; da != nil; da = da.Next {
			if ip := da.Address.IP(); ip != nil && ip.To4() != nil {
				info.DNSServers = append(info.DNSServers, append(net.IP(nil), ip.To4()...))
			}
		}
		result = append(result, info)
	}
	return result, nil
}

func uint32ToIPv4(v uint32) net.IP {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).To4()
}

func readWindowsIPv4Routes() ([]probeRouteInfo, error) {
	if err := procGetIpForwardTable.Find(); err != nil {
		return nil, err
	}
	size := uint32(16384)
	buf := make([]byte, size)
	for attempt := 0; attempt < 4; attempt++ {
		r1, _, _ := procGetIpForwardTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if r1 == 0 {
			break
		}
		if r1 == windowsErrInsufficientBuf && size > 0 {
			buf = make([]byte, size)
			continue
		}
		return nil, fmt.Errorf("GetIpForwardTable failed: %d", r1)
	}
	if len(buf) < 4 {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	rowSize := int(unsafe.Sizeof(windowsMibIPForwardRow{}))
	maxCount := (len(buf) - 4) / rowSize
	if count > maxCount {
		count = maxCount
	}
	routes := make([]probeRouteInfo, 0, count)
	base := unsafe.Add(unsafe.Pointer(&buf[0]), 4)
	for i := 0; i < count; i++ {
		row := (*windowsMibIPForwardRow)(unsafe.Add(base, i*rowSize))
		routes = append(routes, probeRouteInfo{
			DestIP:  uint32ToIPv4(row.ForwardDest),
			MaskIP:  uint32ToIPv4(row.ForwardMask),
			IfIndex: row.ForwardIfIndex,
		})
	}
	return routes, nil
}

// bindWindowsUnicastIf4 binds an IPv4 socket to a specific physical Windows
// interface via IP_UNICAST_IF (which Microsoft Winsock requires in network
// byte order), completely bypassing TUN split routes.
func bindWindowsUnicastIf4(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], ifIndex)
			nbo := *(*int32)(unsafe.Pointer(&b[0]))
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windowsIPUnicastIf, int(nbo))
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func probeResolveHost(ctx context.Context, host string) (string, bool, error) {
	target := getWindowsTunBypass()
	if !target.Active || target.IfIndex == 0 || target.LocalIP == nil {
		return "", false, nil
	}

	for _, dnsServer := range target.DNSServers {
		serverAddr := net.JoinHostPort(dnsServer, "53")
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, network, address string) (net.Conn, error) {
				d := &net.Dialer{
					Timeout:   defaultPingTimeout,
					LocalAddr: &net.UDPAddr{IP: target.LocalIP},
					Control:   bindWindowsUnicastIf4(target.IfIndex),
				}
				return d.DialContext(dialCtx, "udp4", serverAddr)
			},
		}
		qCtx, cancel := context.WithTimeout(ctx, defaultPingTimeout)
		ips, err := resolver.LookupIP(qCtx, "ip4", host)
		cancel()
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil && !isFakeIPv4(v4) {
				return v4.String(), true, nil
			}
		}
	}

	invalidateWindowsTunBypassCache()
	return "", false, nil
}

func probeDialTCP(ctx context.Context, ip string, port int, timeout time.Duration) (net.Conn, bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return nil, false, nil
	}
	target := getWindowsTunBypass()
	if !target.Active || target.IfIndex == 0 || target.LocalIP == nil {
		return nil, false, nil
	}

	d := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: &net.TCPAddr{IP: target.LocalIP},
		Control:   bindWindowsUnicastIf4(target.IfIndex),
	}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(parsed.To4().String(), strconv.Itoa(port)))
	if err != nil {
		if isLocalBindError(err) {
			invalidateWindowsTunBypassCache()
		}
		return nil, true, err
	}
	return conn, true, nil
}

func isLocalBindError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.WSAEADDRNOTAVAIL, windows.WSAENETUNREACH, windows.WSAENETDOWN, windows.WSAEINVAL:
			return true
		}
	}
	return false
}

func probeICMP(ip string, timeout time.Duration) (int, bool, error) {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return 0, false, nil
	}
	target := getWindowsTunBypass()
	if !target.Active || target.IfIndex == 0 || target.LocalIP == nil {
		return 0, false, nil
	}

	dstIP := parsed.To4()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	lc := net.ListenConfig{Control: bindWindowsUnicastIf4(target.IfIndex)}
	conn, err := lc.ListenPacket(ctx, "ip4:icmp", target.LocalIP.String())
	if err != nil {
		if isLocalBindError(err) {
			invalidateWindowsTunBypassCache()
		}
		// Non-privileged processes cannot open raw ip4:icmp sockets; fall back to pro-bing.
		return 0, false, nil
	}
	defer conn.Close()

	id := uint16(os.Getpid() & 0xffff)
	seq := uint16(windowsICMPSeq.Add(1) & 0xffff)
	pkt := make([]byte, 8+len(windowsICMPPayloadMagic))
	pkt[0] = 8 // ICMP Echo Request
	pkt[1] = 0
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], windowsICMPPayloadMagic)
	binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))

	dst := &net.IPAddr{IP: dstIP}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	start := time.Now()
	if _, err := conn.WriteTo(pkt, dst); err != nil {
		if isLocalBindError(err) {
			invalidateWindowsTunBypassCache()
		}
		return -1, true, err
	}

	buf := make([]byte, 1500)
	dstStr := dstIP.String()
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return -1, true, err
		}
		if peer == nil || peer.String() != dstStr {
			continue
		}
		payload, ok := extractICMPv4Reply(buf[:n])
		if !ok || payload[0] != 0 || payload[1] != 0 {
			continue
		}
		gotID := binary.BigEndian.Uint16(payload[4:6])
		gotSeq := binary.BigEndian.Uint16(payload[6:8])
		if gotID != id || gotSeq != seq {
			continue
		}
		if len(payload) >= 8+len(windowsICMPPayloadMagic) && !bytes.Equal(payload[8:8+len(windowsICMPPayloadMagic)], []byte(windowsICMPPayloadMagic)) {
			continue
		}
		ms := int(time.Since(start).Milliseconds())
		if ms < 1 {
			ms = 1
		}
		return ms, true, nil
	}
}
