# libsec-ril.so reconstruction (Samsung GT-N7000)

A C11 reimplementation of Samsung's proprietary legacy vendor RIL
(`libsec-ril.so`, ARM32, RIL API v7) for the Galaxy Note GT-N7000 (Exynos 4210,
XMM6260 modem), rebuilt from the stock blob by reverse engineering.

**Status:** all 113 request IDs are covered: 100 have real code paths and 13
reproduce the stock not-supported handler. Request IDs 10000 and above are
dropped by the libril of this LineageOS build (NULL dispatch), so those paths
are host-tested only. On a GT-N7000 running
LineageOS 24.0 without any shim/wrapper , with a SIM inserted, the following were
verified against the stock blob:
- network registration, SIM I/O and NITZ
- SMS receive and acknowledge
- incoming and outgoing voice calls with audio (through the `@Multiclient`
  socket), plus ringback tone
- Paired with AOSP libril(not custom one) and radio 1.4 legacy

STK, call forwarding/barring, the MO/MT supplementary-service notifications,
depersonalization (8) and the 10xxx OEM requests are host-tested only; the
network scan (48) has an engine test and still needs a run from Settings. See
[docs/COVERAGE.md](docs/COVERAGE.md) for the exact boundary.

Test it with a bind mount (below). Do not flash it over the stock blob.

## Layout

| Path | Contents |
|---|---|
| `src/`, `include/` | The library |
| `tests/` | Host test suite (`test_sipc4.c`) and a sample IPC frame |
| `tools/` | ARM32 build script, device test script, Ghidra decompile script, IPC dump tool |
| `docs/` | Coverage ledger, October 2026 static-analysis report, Ghidra validation notes |
| `evidence/` | Data extracted from the stock blob: symbols, dispatch table, callbacks, strings, REA snapshots |
| `reference/libsec-ril.so` | Stock blob used for the analysis (SHA-256 in `evidence/sha256.txt`; same code as the N7000 vendor blob, which differs only in its dynamic symbol tables) |
| `Makefile` | Host build and tests |
| `Android.bp` | Soong module `libsec-ril-reconstruction` (stem `libsec-ril`); not wired into any product |

### Sources

| File | Role |
|---|---|
| `src/ril.c` | `RIL_Init`, the v7 callback table, startup |
| `src/ril_request.c` | Request queue, staged IPC transactions, timeouts, cancellation, radio-state gating, unsolicited routing |
| `src/ril_handlers.c` | Per-request IPC serializers and response/unsolicited decoders |
| `src/ril_registry.c` | All 113 request IDs and their stock handler addresses |
| `src/sipc4.c`, `src/ril_transport.c` | Samsung IPC4/RFS framing; `/dev/umts_ipc0` and `/dev/umts_rfs0` I/O |
| `src/ril_rfs.c` | RFS command parser (commands are parsed, not executed) |
| `src/ril_sat.c` | STK proactive-command filtering and terminal responses |
| `src/ril_nitz.c` | NITZ decoding with the stock MCC timezone table |
| `src/ril_multiclient.c` | `@Multiclient` socket used by the audio HAL (OEM_HOOK_RAW sound commands) |
| `src/ril_cb.c`, `src/ril_log.c` | Cell broadcast and logging |
| `src/ril_pb.c` | SIM phonebook (10007/10008/10009): storage map, access payloads, entry decoding |

## Build and test

Host tests (x86-64; the host `.so` is for tests only):

```bash
make test
```

With sanitizers:

```bash
make clean && ASAN_OPTIONS=detect_leaks=0 make test CFLAGS='-O1 -g -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' LDFLAGS='-fsanitize=address,undefined'
```

ARM32 library for the phone, using the LineageOS tree's Clang and Bionic
(read-only; nothing is written into the tree). Output: `build-android/libsec-ril.so`.

```bash
tools/build_android_arm32.sh /media/asus/1fe8279b-70f7-47aa-9f0a-f4cb8f8d4a79/android/lineage
```

## Testing on the phone

`tools/n7000_bind_test.sh` bind-mounts a library over
`/system/vendor/lib/libsec-ril.so` and restarts `vendor.ril-daemon`. A reboot
restores the stock blob, and adbd then comes back non-root, so run `adb root`
first.

```bash
adb root
```

```bash
tools/n7000_bind_test.sh build-android/libsec-ril.so
```

Stock baselines must be taken after a cold boot: the stock blob cannot
hot-restart rild, and the modem sends STK traffic only at cold boot.

## Reverse-engineering workflow

`tools/DecompileAddresses.java` is a Ghidra headless post-script that
decompiles a list of addresses. Ghidra loads the blob at image base 0x10000,
so Ghidra address = ELF vaddr + 0x10000. Addresses in the source comments and
in `docs/COVERAGE.md` are ELF vaddrs.

## Safety notes

- On Android the modem transport starts unless `RIL_RECON_DISABLE_MODEM=1`.
  Never run it beside the stock RIL: it reads and writes `/dev/umts_ipc0` and
  `/dev/umts_rfs0`.
- RFS messages can touch persistent EFS/NV data. The RFS dispatcher parses
  commands 1–21 but performs none of them; keep it that way unless each
  command is reproduced exactly.
- Unimplemented request IDs are rejected before anything is sent to the modem;
  the library never fakes success.
- The IPC debug log (`RX ipc …`) includes raw payloads, which can contain
  phone numbers and SIM identifiers. Don't share device logs as-is.
