# Embedded PawnIO Signed Modules

Binary modules embedded for Windows `amd64` hardware sensor telemetry (`LpcIO.bin`, `AMDFamily17.bin`, `IntelMSR.bin`) are unmodified official releases from:

- Repository: https://github.com/namazso/PawnIO.Modules
- Release tag: `0.2.12` (`release_0_2_12.zip`)
- License: GNU Lesser General Public License v2.1 (LGPL-2.1-or-later)

At runtime, `cf-probe` only loads these modules dynamically via the user-installed `PawnIOLib.dll` if present on the target Windows host; systems without PawnIO silently skip hardware Super I/O and CPU MSR/SMN telemetry while retaining native Win32 storage temperature reads.
