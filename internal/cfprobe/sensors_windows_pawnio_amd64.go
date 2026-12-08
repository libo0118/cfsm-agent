//go:build windows && amd64

package cfprobe

import _ "embed"

//go:embed pawnio_modules/LpcIO.bin
var pawnioModLpcIO []byte

//go:embed pawnio_modules/AMDFamily17.bin
var pawnioModAMDFamily17 []byte

//go:embed pawnio_modules/IntelMSR.bin
var pawnioModIntelMSR []byte
