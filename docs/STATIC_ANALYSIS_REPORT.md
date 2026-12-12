# libsec-ril(3).so — static analysis and reconstruction plan

**Original file:** `libsec-ril(3).so` (842,993 bytes)  
**SHA-256:** `f645922bc4b2d67082aa9e2c43c932062199ab36d7d26e07163f786cedf549e1`

## Verified binary characteristics

- ELF32 little-endian ARM EABI5 shared object, stripped ordinary `.symtab` but `.dynsym` still present.
- GNU GCC 4.6.x-google 20120106 (from `.comment`).
- SONAME `libsec-ril.so`; 16 linked libraries.
- 1572 defined exported function symbols (includes bundled C++ STL/PCAP routines; not all are radio functions).
- `RIL_Init` symbol = `0x247c1` (Thumb, actual first instruction `0x247c0`), size 1092 bytes.
- No original source or Ghidra-produced pseudocode is implied by these structural results.

## Identified legacy callback table

The six consecutive 32-bit values at virtual address **0xAA368** in `.data.rel.ro.local` match the historical AOSP `RIL_RadioFunctions` fields:

| Offset | Field | Observed value |
|---|---|---|
| `0x0aa368` | `version` | `7` |
| `0x0aa36c` | `onRequest` | `0x23ed9` |
| `0x0aa370` | `onStateRequest` | `0x23bd5` |
| `0x0aa374` | `supports` | `0x23e29` |
| `0x0aa378` | `onCancel` | `0x23df9` |
| `0x0aa37c` | `getVersion` | `0x23bc9` |

**Interpretation:** probable RIL version **7**, consistent with AOSP Android 4.2.2
`ril.h`. Pointer values have low bit 1, consistent with Thumb function pointers.
Confirmation that `RIL_Init` *returns this exact table* still benefits from
Ghidra cross-reference/value-flow inspection.

Reference: https://android.googlesource.com/platform/hardware/ril/+/android-4.2.2_r1/include/telephony/ril.h

## Recovered request dispatch registry

114 consecutive 20-byte records at virtual addresses `0xAB010`—`0xAB8E4`.
The inferred layout is `(request_id, handler_ptr, copier_ptr, freer_ptr, group)`.
The group is 0xFFFFFFFF on the last entry and requires validation; there is
no automatic claim that all 114 requests work.

See `request_dispatch_114.csv` for the complete mapping. Sample:

| Request ID | Handler | Handler virtual address |
|---:|---|---|
| 1 | `requestGetSIMStatus` | `0x2798d` |
| 2 | `requestEnterSimPin` | `0x27a7d` |
| 10 | `requestDial` | `0x25891` |
| 19 | `requestSignalStrength` | `0x2c951` |
| 23 | `requestRadioPower` | `0x24e9d` |
| 25 | `requestSendSMS` | `0x2a811` |
| 27 | `requestSetupDataCall` | `0x331c1` |
| 38 | `requestGetIMEI` | `0x2e62d` |

## Device interfaces visible in strings

- `/dev/umts_ipc0` — potential main Samsung IPC transport.
- `/dev/umts_rfs0` — potential remote file system channel for modem.
- `/dev/umts_boot0` — potential modem boot interface.
- `/dev/dpram0` — additional DPRAM transport hint.
- `/sys/class/modemctl/xmm/sim` — Intel XMM control path.
- `processIPC`, `processRFS`, `StartRXReader`, `Modem_Boot`, `ipc_recv_*` are
  actual exported symbol names, and `RxRFS_*`/`TxRFS_*` names indicate substantial
  RFS implementation.

**Do not assume all these paths are actively accessed on one specific device.**
Find each `open()`/`ioctl()`/`read()`/`write()` xref before selecting a transport.

## Dependencies (DT_NEEDED)

- `liblog.so`
- `libcutils-v29.so`
- `libutils.so`
- `libril.so`
- `libsqlite.so`
- `libhardware_legacy.so`
- `libbinder.so`
- `libstlport.so`
- `libdl.so`
- `libcrypto.so`
- `libsecnativefeature.so`
- `libexpat.so`
- `libssl.so`
- `libc.so`
- `libstdc++_vendor.so`
- `libm.so`

## Critical engineering distinction

The legacy Samsung RIL library is **not** an Android 16 HIDL 1.6 or AIDL radio
implementation. Compiling it to ELF32 is only the starting condition.
Legacy RIL v7 structs, request encoding, asynchronous completion, unsol
notifications, SIM state handling, modem boot/reset, Samsung IPC and RFS,
security contexts and the specific LineageOS 23.2 bridge all need to match.

In particular, `libril.so`, `libstlport.so`, `libcutils-v29.so` and
`libsecnativefeature.so` are original dependencies. The reconstruction avoids
them only where the called behavior has been replaced or omitted explicitly;
for example, the carrier-only `SecNativeFeature` retry branch is not claimed.

## Validated work vs not done

Done: ELF/relocations/symbols, callback table, 114 dispatch records, direct
Ghidra validation, IPC/RFS framing, asynchronous request engine, 75 executable
request paths, selected unsolicited routing, setup-data-call protocol stages,
host/sanitizer tests, and an Android 16 ARM32 Bionic link. See `COVERAGE.md` and
`GHIDRA_VALIDATION_2026-10-21.md` for the exact boundary.

Not done: the remaining 25 requests, RFS filesystem/NV execution, complete
unsolicited SIM/STK/SMS/network/call state reconciliation, CDMA data setup,
kernel rmnet configuration, an in-place Soong module build, or modem hardware
validation.

## Suggested REA + Ghidra order

1. Import ELF as ARM32 little-endian with Thumb recognition.
2. Decompile `RIL_Init` at 0x247c0 and trace return value to `0xAA368` table.
3. Decompile `onRequest` at 0x23ed8 and `CreateRequest` at 0x2361c;
   correlate them with `request_dispatch_114.csv`.
4. Trace `processIPC` (0x20aac) and `processRFS` (0x20c88).
5. Trace `StartRXReader` (0x222fc), `Modem_Boot` (0x22678), device open,
   socket operations, `ioctl` semantics, packet framing, sequences, timeouts.
6. Recover request serializers/deserializers and unsol handling.
7. Reimplement the protocol and per-request handlers in separated C/C++ modules.
8. Keep the library standalone from Radio HAL/HIDL/AIDL/VINTF. Validate further
   only with controlled offline captures unless the user separately authorizes
   device work.

### Evidence limitations

The disassembly file uses LLVM Thumb decoding; literal pools that belong to
functions may appear as undecodable instructions. Use Ghidra data/flow analysis
rather than treating disassembly of literal pools as executable code.
