//go:build windows && !amd64

package cfprobe

var (
	pawnioModLpcIO       []byte
	pawnioModAMDFamily17 []byte
	pawnioModIntelMSR    []byte
)
