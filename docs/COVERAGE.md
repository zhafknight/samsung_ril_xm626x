# Reconstruction coverage and validation

This ledger describes the code in this directory, not the capabilities of the
stock blob. “Implemented” means that the request has a real asynchronous code
path and a serializer/decoder derived from the supplied ELF. Device results on
the GT-N7000 are listed separately in "GT-N7000 device validation" below.

## Evidence boundary

- Authoritative input: `reference/libsec-ril.so`, SHA-256
  `f645922bc4b2d67082aa9e2c43c932062199ab36d7d26e07163f786cedf549e1`.
  This matches `evidence/sha256.txt`.
- ELF: ARM32 little-endian, EABI5, Thumb functions, legacy RIL v7.
- REA artifact inspection evidence ID:
  `ev_bef097e2e081cf7ac076993e54a34536e0815c162719fbd10718dc89c16ee401`.
- Ghidra 12.1.4 is installed at `/home/asus/tools/ghidra_12.1.4_PUBLIC` and was
  run headlessly against the original ELF. The REA Ghidra bridge itself cannot
  bind its Unix socket in this sandbox (`SocketException: Operation not
  permitted`), so the reusable project and `tools/DecompileAddresses.java`
  were invoked directly. Existing REA Hopper evidence IDs remain valid.
  On 2026-12-04 REA (Hopper provider) connected and worked; REA's own Ghidra
  provider needs `GHIDRA_INSTALL_DIR` and Ghidra 12.2 or newer, so the 12.1.4
  install is still driven headless.
  Direct-Ghidra findings and the address/image-base convention are recorded in
  `docs/GHIDRA_VALIDATION_2026-10-21.md`.
- The static analysis (October 2026) used no device. Device testing on the
  GT-N7000 started on 2026-12-04, always through a bind mount; nothing was
  flashed. The LineageOS 23.2 tree is used read-only for the ARM32 build.
- No Replicant source was copied into this worktree.

## Infrastructure

| Area | Implemented | Original-binary evidence | Remaining gap |
|---|---|---|---|
| Legacy entrypoint | v7 callback table, copied `RIL_Env`, dynamic state, cancellation, exact version string; `supports()` returns 1 like the blob | Ghidra: `RIL_Init` `0x247c0`, table `0xaa368`, callbacks `0x23bc8`–`0x23ed8` | Property setup, wake locks and the blob's auxiliary init modules remain incomplete |
| IPC framing | 7-byte `u16le length,mseq,aseq,group,index,type` header, bounded stream reassembly, TX | `processIPC` `0x20aac`, `IPC_send_singleIPC` `0x20a08`, Tx family | Device capture validation |
| Sequence/error handling | Sequence cycle 1…254,0 and exact generic-error switch | `get_msg_sequence`; `convertGenCmdError` `0x22bc4` | Unrecognized vendor error values remain generic |
| Main transport | `/dev/umts_boot0` boot polling, O_RDWR IPC/RFS opens, two-second reopen, select loop, uevent socket, ioctl `0x6f27`, partial/full writes with 100 ms retry | Ghidra: `Modem_Boot` `0x22678`, `start_cp_boot` `0x6bf88`, `StartRXReader` `0x222fc`; `processIPC`; `processRFS` | MD5/NV-validity helpers, boot property side effect and reset recovery orchestration |
| RFS framing/dispatch | Fragmented/coalesced `u32le` length frames, bounded at 512 KiB; exact opcode/sequence extraction and classification for commands 1–21 | `processRFS` `0x20c88`, `ipc_recv_rfs` `0x3ce20` | EFS/NV command execution and confirmations remain deliberately fail-closed pending path confinement and payload recovery |
| Request engine | FIFO worker, immediate input serialization, token ownership, up to six monotonic stages, per-stage deadlines, active/queued cancellation, radio-off whitelist and conservative nonzero `aseq` correlation | `onRequest`, `CreateRequest`, `WaitForExpectedCmd` `0x2191c`, IPC send helpers | Blob uses multiple category queues; zero `aseq` remains accepted because the stock waiter does not compare sequence fields |
| Unsolicited routing | Call status/ring/waiting, voice-network state, incoming/status-report SMS and data-call-list notifications | `ipc_recv_call` `0x3c30c`, `ipc_recv_sms` `0x3c6e8`, `ipc_recv_network` `0x3c61c`, `ipc_recv_gprs` `0x3c4c4` | Cell broadcast, USSD, SIM/STK and richer call/network reconciliation remain incomplete |
| Reconnect handling | IPC/RFS reopen loop plus immediate `RADIO_NOT_AVAILABLE` completion of an active request after transport loss | `StartRXReader` `0x222fc`, `processIPC`, `processRFS` | Full stock CP reset/rebootstrap/property orchestration is not reconstructed |
| HAL boundary | No HIDL/AIDL/VINTF/Radio HAL code | Explicit task exclusion | Intentionally excluded |

The engine copies `RIL_Env` rather than retaining a caller-owned pointer. An
ASan run found the original reconstruction’s pointer-lifetime defect; the copy
was added and the same test then passed.

## Implemented request paths

All rows have binary-derived behavior fixtures in `tests/test_sipc4.c`. Response
callbacks are synchronous with respect to `OnRequestComplete`, so stack response
objects remain valid for the required callback lifetime.

| IDs | Domain | Recovered behavior | Status |
|---|---|---|---|
| 1 | SIM | Get PIN/card status (`5/1/GET`), pre-IMS 436-byte card/app response | Partial: app type is fixed to USIM; central SIM-type cache is absent |
| 10014 | SIM | Query lock information (`5/8/GET`), two-byte request selector and four modem bytes widened to four integers | Static match to `requestGetLockInfo` `0x29108`, Tx `0x46350`, and Rx `0x483c8`; no modem test |
| 2–5 | SIM | PIN, PUK, PIN2, PUK2; exact 19-byte credential payload and reversed PUK/new-PIN slots | Static match + host fixtures; no modem test |
| 6–7 | SIM | Change PIN/PIN2; exact 81-byte two-credential payload | Static match + host fixtures; no modem test |
| 71 | SIM Toolkit | Handle-call-setup request with the blob's local success behavior | Observable completion matches `requestHandleCallSetUpRequestedFromSim` `0x685d8`; proactive-command cache/unsolicited handling remains absent |
| 67–68 | SIM Toolkit | Get/set the 20-byte terminal profile over `14/1`; bounded fixed-size set payload | Static match to request handlers `0x6833c`/`0x683f8`, Tx `0x58b5c`/`0x58ca4`, and Rx `0x5a564`; oversized profiles are rejected instead of reproducing the blob's unsafe copy |
| 69–70 | SIM Toolkit | Envelope command (`14/2`) with 264-byte frame and two response stages; terminal response (`14/3`) with 520-byte frame and TLV validation | Static match to requests `0x681f0`/`0x684c8`, Tx `0x58bbc`/`0x58d38`, and envelope Rx `0x5a6f8`; vendor feature short-circuit and proactive-command cache remain absent |
| 10013 | SIM phonebook | Query 3G phonebook capability (`6/5/GET`) and decode up to 13 seven-byte records into the exact 208-byte result | Static match to request `0x68dbc`, Tx `0x57c70`, and Rx `0x589cc` |
| 11 | identity | IMSI request and exact 16-byte callback | Static match + host fixtures; blob’s optional IMSI encryption/property side effect is absent |
| 38–39 | identity | IMEI query; exact split of a 17-byte modem identity into 15-byte IMEI and cached two-byte IMEISV; local IMEISV query | Static match to requests `0x2e62c`/`0x2e770` and Rx `0x56438`, including stock request-not-supported result before the cache exists |
| 10021–10023 | identity | Local 16-byte OEM serial/manufacture-date/barcode records backed by `ril.*` properties | Static match to handlers `0x2e818`/`0x2e900`/`0x2e9e8`; host fallback exposes the blob's literal `"r"` default and Android builds read system properties |
| 19 | network | Signal-strength query and 48-byte legacy result | Partial: blob preserves a prior low RSSI byte; current code emits the recovered current-byte fields |
| 20–21 | network | Voice/data registration query (`8/5/GET`), exact domain selectors, status/ACT maps and legacy string-array responses | Ghidra match to `requestRegistrationState` `0x2c9e0`, `requestGprsRegistrationState` `0x2ca6c`, `RxNET_ResNetworkRegistration` `0x4e350` and `Act_Ipc2Ril` `0x504e4`; no modem test |
| 22 | network | Current operator query (`8/3/GET`) and numeric PLMN fallback | Ghidra match to `requestOperator` `0x2caf8` and `RxNET_ResCurrentPLMN` `0x4e670`; product-specific external operator-name table is absent |
| 23 | radio | Low-power on/off request, on-path SIM-status follow-up, state transition | Static match + host fixture; modem boot/power hardware path not tested |
| 24 | calls | Burst DTMF, fixed 84-byte payload, GET then SET response stages | Static match + asynchronous two-stage engine support |
| 9 | calls | Current-call query (`2/6/GET`), bounded variable record decoding, stable modem-ID mapping and pointer-array callback | Ghidra match to `requestGetCurrentCalls` `0x257c4`, `TxCall_GetCallList` `0x4cf24`, `RxCall_CallList` `0x4c244` and call-map helpers; unsolicited call-cache reconciliation remains partial |
| 10, 10016 | calls | Normal/emergency originate, fixed 92-byte payload, TOA/CLIR/extension fields and normal-call status follow-up | Ghidra match to `requestDial` `0x25890`, `requestDialEmergency` `0x25c20` and `TxCall_ExecOriginate` `0x4cdec`; no modem test |
| 12 | calls | Mapped call hangup through fixed 85-byte manage-call command and call-status follow-up | Ghidra match to `requestHangup` `0x25e50` and `TxSS_SetManageCall` `0x4d150`; emergency/data/video branches remain absent |
| 18 | calls | Cached two-int last-call-failure response, updated from call-status notifications with the blob's primary/extended cause tables | Ghidra match to `requestLastCallFailCause` `0x26030`, `RxCall_CallStatus` `0x4c8c8`, and exact `.rodata` tables at `0x94b28`/`0x94b58`; broader unsolicited call reconciliation remains partial |
| 49–50 | calls | Continuous DTMF start/stop (`2/8/SET`), tone payload, idle-stop local completion | Normal framework sequence matches `requestPhoneOffstatehandler+0x47c` and `TxCall_SetContDTMF` `0x4d0e4`; nested/overlapping starts do not yet reproduce the blob's stop-then-restart branch |
| 40 | calls | Answer call (`2/4/EXEC`, response `GET`) | Static match + host fixture |
| 13–17, 52, 72 | calls | Hangup waiting/background, hangup foreground/resume background, switch held/active, conference, separate connection, reject incoming (UDUB), and explicit transfer through fixed-size `12/7/SET` manage-call commands | Ghidra/static match to handlers `0x26060`/`0x2632c`/`0x264d4`/`0x26754`/`0x2660c`/`0x26210`/`0x26870` and `TxSS_SetManageCall` `0x4d150`; partial because the blob's current-call cache gates, direct `TxCall_ExecRelease` alternative, and SAT SS-error hook are absent |
| 10019–10020 | calls | Get/set line-ID mode (`2/10` GET/SET) | Static match to requests `0x26af8`/`0x26b84`, Tx `0x4d2c0`/`0x4d31c`, and Rx `0x4ccac` |
| 41 | data | CID 1–3 PDP deactivation, exact 104-byte payload and two response stages | Partial: modem transaction exists; cached interface/IP cleanup is not reconstructed |
| 27 | data | GSM setup-data-call transaction: optional deactivate/status, 804-byte port list, 127-byte PDP definition, 104-byte activation, IP-cache notification, and final call-status response | Protocol transaction matches `requestSetupDataCall` `0x331c0`, `requestSetupDefaultPDP` `0x337ac`, Tx `0x439c8`/`0x43a84`/`0x43d00`, Rx `0x42fc4`/`0x43290`; partial because CDMA setup, kernel rmnet/ioctl configuration and live-modem validation are absent |
| 45–46 | network | Query selection mode; automatic PLMN selection | Static match, including PLMN mode table |
| 53–54 | audio | Set/get microphone mute | Static match + host fixtures |
| 30 | supplementary service | Cancel USSD session with exact fixed 185-byte payload (`12/8/EXEC`) | Static match to `requestCancelUSSDSession` `0x2d758` and `TxSS_CancelUSSDSession` `0x53da8` |
| 29 | supplementary service | Send USSD over `12/8/EXEC`, including the stock GSM-7 `@`/`$` mapping, 182-byte packed bound and fixed 185-byte payload | REA Hopper request/Tx/packer evidence `ev_dc17e980d22cbe9528e246b3b77d7729f253548c3f1acc20966bec26ee8b87aa`, `ev_f01d99ce4e4de01a0475ab9df6af3c5104f54150cd4197c8f606ed622593af85`, `ev_16fbe36cae8d2936d0436d7d5294272efb8f541b804ce8104093ae6309bddc5b`; incoming USSD notifications remain absent |
| 31–32 | calls/supplementary service | Query CLIR plus the blob's local-only cached CLIR setter | Static match to `requestClirStatus` `0x2d888`, `requestSetClirStatus` `0x2d948`, and `RxSS_CLIConfiguration` `0x529cc` |
| 35–36 | calls/supplementary service | Get/set call waiting, exact RIL/IPC service-class conversion and response folding | Static match to request handlers `0x2d974`/`0x2da6c`, Tx helpers `0x53a7c`/`0x53adc`, and `RxSS_ResCallWaiting` `0x52884` |
| 55 | calls/supplementary service | CLIP status query and result mapping | Static match to `requestClipStatus` `0x2d7e4`, `TxSS_GetCLIPStatus` `0x5394c`, and `RxSS_CLIConfiguration` |
| 80–81 | calls/audio | Set/get TTY mode with exact FULL/VCO `1↔3` conversion | Static match to requests `0x35354`/`0x35290`, Tx `0x5ae64`/`0x5ae04`, and Rx `0x5be1c` |
| 63–64 | SMS | Save/delete SIM SMS; Samsung extended write arguments, SMSC or `class2` encoding, slot conversion, variable save frame, and two-stage completions | Static match to requests `0x2adec`/`0x2b1d4`, Tx `0x4a8d8`/`0x4a984`, and host fixtures; delete also has a live pseudo-terminal transaction test |
| 25 | SMS | SMS submit over `4/1/EXEC`, optional SMSC composition, multipart UDH classification, GET/SET stages, `RIL_SMS_Response` decoding and modem-error mapping | Ghidra match to `requestSendSMS` `0x2a810`, `getUserDataHeaderInfo` `0x2a4e0`, `TxSMS_ExecSendMsg` `0x4a68c`, and `RxSMS_NotiSendMsg` `0x496f4`; no modem test |
| 10012 | SMS | Read a one-based SIM slot over `4/3/GET` and return the modem PDU as uppercase hexadecimal | Static match to request `0x2b0d8`, Tx `0x4ab94`, and Rx `0x49d64`; malformed/truncated responses are rejected safely |
| 65–66 | network | Set/get band selection and recovered RIL-to-IPC masks | Partial for uncommon masks that the blob response reads through one byte |
| 47 | network | Manual five/six-digit PLMN selection, including `'#'` padding and the default `0xff` access-technology selector | REA Hopper request/Tx evidence `ev_d6589c0a6d3954e7e9e8002106ab1baaaf6f05ee7a529d4c4e1f851bd596a402` / `ev_d9845fb98ef69b1b712562b7a9c6e3788a5aa7a37fc48601fb6a27c354596574`; optional feature suffix/cache inference is omitted |
| 73–74 | network | Set/get preferred network type and exact `.rodata` conversion tables | Static match + host fixtures |
| 100–101 | SMS | Get/set SMSC encoded hex, fixed 12-byte set payload | Static match; invalid/odd/oversized hex is rejected safely |
| 102 | SMS | SMS memory status with framework boolean to Samsung 1/2 conversion | Static match + host fixture |
| 10017 | SMS | Query SIM stored-message capacity (`4/9/GET`) and return `{available,total}` | Static match to request `0x2b634`, Tx `0x4ae10`, and Rx `0x4a2b0` |
| 51 | identity | Baseband/software version query (`10/1/GET`) with required `0xff` selector and stock four-byte callback-length quirk | REA Hopper request/Tx/Rx evidence `ev_ea03fe87efbd6028ab1d309b951a4632ece26a20d9cffa1e838ca9224a7e4ec0`, `ev_e48059c839ea04f345b4b0498d9dfd103792f56ef2275cf238eae60983e6b37b`, `ev_f9bea3996a03eee6832e1003b501715fc3422c04376d5ba6a4d9c2d7f4fd5e28`; property fan-out is not reproduced |
| 61 | radio/network | Screen-state local completion and exact voice-network-state unsolicited notification on screen-on | REA Hopper evidence `ev_6e4a164db5914e6cb3c629e0a0e32f5ebb255263daecb0c9a690ed95e3da12f6` / `ev_070f91d93f3a224a7b90c36dd0399650d2f510a0521e25c949f6913615ba3d9e`; fast-dormancy side effects remain absent |
| 56 | data | Local last-PDP-failure response, including the blob's `0x23`/`0x6f` to `0xffff` rule | Ghidra match to wrapper `requestLastDataCallFailCause` `0x332c8` and `requestLastPDPFailCause` `0x33ec0`; full IPC-to-RIL failure-cause cache updates remain absent |
| 57 | data | PDP context list (`13/4/GET`), count + `{cid,active}` decoding into three v6 records, plus bounded IPv4/IPv6 cache ingestion from `13/9/SET` | Ghidra match to wrapper `requestDataCallList` `0x333b0`, `requestPDPContextList` `0x341b0`, `RxGPRS_ResPDPActDeact` `0x43688`, `RxGPRS_ResIPConfiguration` `0x42fc4`, and `ipc_recv_gprs` `0x3c4c4`; interface ioctl/configuration side effects are absent |

### Added 2026-12-04 (the last 13)

These were reconstructed from Ghidra headless decompilation of the handlers
named below (Ghidra address = vaddr + 0x10000), cross-checked in REA (Hopper).
Every ID at or above 10000 has a **NULL dispatch entry in the libril of this
LineageOS build** (`android_hardware_samsung_smdk4210/ril/libril`), so rild
answers them itself and they never reach any vendor RIL; those paths are
host-tested only. 8 and 48 are reachable.

| IDs | Domain | Recovered behavior | Status |
|---|---|---|---|
| 8 | SIM | Depersonalization: 5/02 SET, 42 bytes {perso type, 0, len, key}; 30 s; reply 5/02 type 2 | Static match to `requestEnterNetworkDepersonalization`; host fixture. The perso-lock state comes from 5/01 notifications with payload[0] 5..8 |
| 48 | network | Available-network scan: 8/04 GET (210 s), then 8/0b GET (140 s, reply ignored). Duplicate PLMNs merged on the raw 6 bytes, trailing `#` trimmed, status 2/3/4 -> available/current/forbidden, else unknown; 5 strings per network (`ro.ril.telephony.mqanelements=5`), max 20 | Static match to `requestQueryAvailableNetworks` and `RxNET_ResPLMNList`; engine test covers the follow-up. The operator-name table lookup (`lookupOpnameTable`) has no table on this device, so the numeric PLMN is used as the name, as stock does |
| 10001 | SMS | Set cell-broadcast config: hex id list -> 4/14 SET {enable, selection, max, ids padded with 0xffff; selection 0xb0 or 1 -> all 0xffff} | Static match to `requestSetCBConfig` / `TxSMS_SetCBConfiguration` |
| 10002 | SMS | Get cell-broadcast config: 4/14 GET -> {4 ints, `%04x` id list} | Static match to `requestGetCBConfig` / `RxSMS_ResCBConfiguration`; engine test |
| 10005 | supplementary service | Send encoded USSD: 12/08 EXEC, 185 bytes {1, dcs, len <= 0xb6, bytes}; 35 s. Modem 0x800d -> error 14 and UNSOL 11001 | Static match; engine test |
| 10007 | SIM phonebook | Storage info: 6/02 SET {storage}, 6/04 GET (cached index range), 6/02 GET -> five ints | Static match to `requestGetStorageInfo` `0x687cc`, `RxPB_ResPhoneBookEntriseInfo` `0x57d60`, `RxPB_ResPhoneBookStorage` `0x57de8`; engine test |
| 10008 | SIM phonebook | Read entry: 6/01 GET {1, storage, index, index}; 100 s. Modem status 0x15 (empty) inside the cached range retries at index+1. 2G and 3G (TLV) record decoding, alpha as lowercase hex (UCS-2 byte-swapped), `+` placement and p/w -> `,`/`;` in the first number | Static match to `requestGetPBEntry` `0x689a8`, `RxPB_ResPhoneBookGetEntry` `0x57e6c`; engine test with the retry |
| 10009 | SIM phonebook | Add/delete/edit: 6/02 SET {storage}, optional PIN2 verify for FDN (5/01 SET {9, len, 0, pin2}), 6/01 EXEC (2G record or 3G TLVs: alpha, number, email, ANR), then the 6/01 NOTI index. Errors 1..10 and 1000..1006 kept, 11 -> 1001, else GENERIC_FAILURE | Static match to `requestAccessPBEntry` `0x68af4`, `TxPB_PhoneBookAccess` `0x5762c`, `RxPB_NotiPhoneBookAccessEntry` `0x5896c`; engine test |
| 10010 | calls | Video call: 2/01 EXEC 92 bytes with call type 0x0300, CLIR cache, `/ext` suffix; 0x800d -> GENERIC_FAILURE, last-call-fail 0xf1 and CALL_STATE_CHANGED | Static match to `requestDialVideoCall`; engine test |
| 10011 | calls | Call deflection: 12/07 SET, 85 bytes {8, 0, len <= 0x52, number}; 35 s | Static match; the stock 0x704/0x708 call-state gates are not reproduced |
| 10018 | SIM Toolkit | 14/0d EVENT with no payload; completes right after the send | Static match; engine test |
| 10050 | network | Set preferred-network list entry: 8/01 SET 9 bytes {mode, index-1, PLMN padded with `#`, act (gsm 1, compact 0x20, utran 4)} | Static match to `requestSetPreferredNetworkList` |
| 10051 | network | Get preferred-network list: 8/01 GET (35 s) -> array of {index+1, name, plmn, gsm, compact, utran, 0}; act 0xff -> all zero | Static match to `requestGetPreferredNetworkList`; host fixture |

Also fixed while doing this: `convertGenCmdError` maps modem status 0x800d
to 21 (it previously fell through to the generic 9999).

That is 100 of 113 unique registered IDs with executable paths, and the other
13 reproduce the stock not-supported handler, so all 113 are covered (2026-12-04:
28, 33, 34, 37, 42 call-barring path, 43, 44, 89, 90, 91 added; 26 reproduces
the stock no-completion handler; 59 covers the OEM sound function only).

Thirteen additional registry entries exactly match the stock binary's common
handler at `0x234cc`, which immediately completes with
`RIL_E_REQUEST_NOT_SUPPORTED` and performs no modem write:

`58, 60, 62, 75, 76, 77, 95, 103, 104, 108, 10031, 10032, 10033`.

No request ID fails closed any more (59 still returns not-supported for
every OEM function other than sound, and RFS/NV is not executed).

Known deviations from stock in the added IDs: `backup_nv_data` is not called,
the 0x704/0x708 call-state gates (10011) and CSC feature switches are not
reproduced, and `lookupOpnameTable` has no table on this device.

USSD notifications, full unsolicited state
reconciliation, kernel network-interface configuration and RFS filesystem/NV
execution are not yet implemented. The RFS parser recognizes all 21 stock
opcodes but does not perform or acknowledge their operations.

## Host validation

Normal build and tests:

```sh
make clean && make test
```

The suite checks malformed, fragmented and coalesced IPC/RFS frames; exact
command payloads; conversion tables; generic errors; the 436-byte card-status
shape; callback ABI; a full duplex pseudo-terminal request/response; a two-stage
SMS transaction; SIM-stored SMS read/write codecs; manual PLMN selection;
baseband-version and screen-state behavior; GSM-7 USSD transmission; data-call
list/IP-configuration fixtures; a 264-byte two-stage SIM
Toolkit envelope transaction; local IMEISV/OEM identity responses;
continuous-DTMF start/stop plus idle-stop; the complete request-27 IPC exchange
with an interleaved IP notification and wrong-sequence rejection; unsolicited
call/network/SMS/data routing; RFS opcode classification; transport-disconnect
completion; lock-info decoding; and active-request cancellation.

ASan/UBSan:

```sh
make clean
make CFLAGS='-O1 -g -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer' all
ASAN_OPTIONS=detect_leaks=0 ./build/test_sipc4
```

LeakSanitizer itself cannot run in this ptraced container; address and undefined
behavior checks pass with leak detection disabled. The source also compiles and
links against the supplied LineageOS 23.2 Android 16 toolchain/Bionic artifacts
as `build-android/libsec-ril.so`: ELF32 ARM EABI5, vendor/API-36 flags, SONAME
`libsec-ril.so`, one `NEEDED` entry (`libc.so`) and one exported implementation
symbol (`RIL_Init`). `Android.bp` passes the tree's `bpfmt` check and requests a
vendor-only 32-bit module named `libsec-ril-reconstruction` without wiring it to
any product package or Radio HAL. A full isolated Soong graph-generation attempt
was made from a disposable tree view; it did not reach the module build because
unrelated `test_package` modules reject generated-output paths crossing the
symlinked temporary tree boundary. The real Lineage checkout was not modified.

## Deployment status

Do not flash this library. Hardware boot, remaining unsolicited state machines,
RFS semantics, rmnet configuration, SELinux/device permissions and the remaining
functional gaps listed above are required before it can replace the stock RIL.
Preserve the stock blob and capture controlled modem traces before device
validation.

## GT-N7000 device validation (2026-12-04)

Target: GT-N7000, LineageOS 23.2 userdebug, 3.4.67 kernel, baseband
N7000DXLS8, rild -> `libsecril-shim.so` -> `/system/vendor/lib/libsec-ril.so`,
no SIM card inserted. The N7000 proprietary blob (SHA-256 `c18ab130…`) has
byte-identical code to the analyzed `f645922b…` blob; only its `.dynsym`/`.dynstr`
placement and `.dynamic` entries differ, so every address in this ledger
applies unchanged. Ghidra 12.1.4 re-imported it at image base `0x10000`.

Test method: the build was bind-mounted over the stock file
(`mount -o bind`) and `vendor.ril-daemon` restarted. Nothing on `/system` or
`/vendor` was written; a reboot restores the stock blob. Stock baseline was
captured after a cold boot (the stock blob does not recover from a hot rild
restart: it stays RADIO_UNAVAILABLE waiting for a CP reset).

Framework-visible results (RILJ), reconstruction vs stock, identical:
VOICE_REGISTRATION_STATE (REG_DENIED_EM), DATA_REGISTRATION_STATE (same
LAC/CID), OPERATOR (numeric only), QUERY_NETWORK_SELECTION_MODE, GET_SIM_STATUS
(CARDSTATE_ABSENT, APPTYPE_UNKNOWN), BASEBAND_VERSION, VOICE_RADIO_TECH,
DEVICE_IDENTITY, GSM_SET_BROADCAST_CONFIG, RADIO_POWER, UNSOL_SIGNAL_STRENGTH.
Remaining difference: GSM_SMS_BROADCAST_ACTIVATION (91) returns
REQUEST_NOT_SUPPORTED here, GENERIC_FAILURE on stock. No RFS frames were sent
by the modem in this configuration (cbd owns NV), no crashes.

Fixes driven by the device trace and confirmed in the decompile:

| Area | Stock evidence | Change |
|---|---|---|
| General response | `WaitForExpectedCmd` `0x2191c`: a `0x80/0x01` naming the awaited group/index ends the wait with `convertGenCmdError` | Successful generic responses now satisfy the awaited stage (request 73 previously timed out after 35 s and blocked the queue) |
| Registration 20/21 | `RxNET_ResNetworkRegistration` `0x4e350` has no length check and reads payload bytes 0..10 | Accept the real 11-byte reply; cache the technology byte (context `0x165`) |
| Signal strength | `ipc_recv_display` `0x3c6c4`, `RxDis_ResIconInformation` `0x523c4`, `RxDis_ResRssiInformation` `0x5257c`, `Rssi_Ipc2Ril` `0x523a4` | 7/1 and 7/6 notifications now emit `UNSOL_SIGNAL_STRENGTH` with the stock 48-byte layout and the shared low/high byte cache |
| SIM status | `RxSEC_ResSimCardType` `0x48458`, `RxSEC_ResPinStatus` `0x466d4` | App type comes from the 5/7 card-type cache (1..3) and is otherwise UNKNOWN |
| Request 90 | `requestSetGsmBroadcastSmsConfig` `0x2bc7c`, `TxSMS_GetCBConfiguration` `0x4b2ec` | Range validation (0..7000), empty 4/14 GET, 10 s wait whose result is ignored, success |
| `MAX_TIMEOUT` | exported data object `0xab004` = `{0x7fffffff, 0}` | Exported so `libsecril-shim` can patch it |
| Logging | blob logs to the radio buffer | `ril_log.c` resolves `__android_log_buf_write` at runtime; IPC TX/RX traced at debug level |

Regression fixtures for these frames are in `test_n7000_trace_fixtures()` and
the async engine test.

### With a SIM card (2026-12-04)

Same method; stock baseline from a cold boot with the SIM inserted. The
reconstruction reaches IN_SERVICE with the SIM LOADED, and its per-request
RILJ error set equals the stock one (the only error-1 responses are the
pre-`RIL_CONNECTED` requests of a hot rild restart). SIM_IO (64/64 reads),
QUERY_FACILITY_LOCK, GET_IMSI, GSM_SET_BROADCAST_CONFIG,
GSM_SMS_BROADCAST_ACTIVATION, SET_CLIR, registration and operator match stock.
SETUP_DATA_CALL fails identically on stock (modem rejects PDP define `0d/01`
with generic status `0x0093`). NITZ after an airplane-mode toggle:
`UNSOL_NITZ_TIME_RECEIVED` with the stock 65-byte `yy/mm/dd,hh:mm:ss+tz,dst,zone`
string, accepted by ServiceStateTracker.

| Area | Stock evidence | Change |
|---|---|---|
| Radio state | `RxPWR_LPMtoNormalCompletedNotify` `0x4bfcc`, `RxPWR_PowerCompletedNotify` `0x4bf7c`, `RxSEC_ResPinStatus` `0x466d4`, gate in `onRequest` | 1/7 NOTI {2} after power-on -> SIM_NOT_READY; 1/1 -> OFF; 5/1 NOTI 0x82 -> SIM_READY, 0x80/0x84/locks -> SIM_LOCKED_OR_ABSENT |
| Generic errors | stock handlers: `if (9 < err - 1) err = 2` | unknown modem errors complete with GENERIC_FAILURE instead of 9999 |
| 28 SIM_IO | `requestSimIO`, `RxSEC_ResRSIMAccess` `0x479b8` | 5/5 GET, FCP -> 15-byte EF response (incl. the record-length-2 quirk), lowercase hex, FDN update rejected |
| 42 / 43 | `requestQueryFacilityLock` `0x276b0`, `requestSetFacilityLock` `0x28e10`, `requestSetFDNLock` `0x28c40`, `TxSEC_SetPhoneLock` `0x459b4`, `TxSS_GetCallBarringStatus` `0x53f78`, `TxSS_SetCallBarring` `0x53ec0`, `RxSS_ResCallBarring` `0x53778` | SC/FD 5/2 paths, FDN PIN2 verify + lock, barring 12/3 query/set with class mask; other facilities complete locally like stock. Not reproduced: the encrypted-PIN system property written when enabling the SIM lock |
| 33 / 34 | `requestGetCallForwardingStatus` `0x2dbac`, `requestSetCallForwardingStatus` `0x2dcd4`, `TxSS_*CallForwarding` `0x53b54`/`0x53bc0`, `RxSS_CFConfiguration` `0x52b1c` | 12/5 GET/SET, CF tables `ConvertCFToIpcType`/`ConvertToIPCMode`/`ConvertCFRilType`, 87-byte entries merged by number/time/status into class sums |
| 44 | `requestChangeBarringPwd` `0x2de34`, `TxSS_ChangeCBPwd` `0x53e30` | 12/4 SET {old, new, new}; the blob reads a fourth string that libril does not pass, so the new password is repeated |
| 37 / 26 | `requestSMSAcknowledge` `0x2b308`, `TxSMS_ExecDeliverReport` `0x4a9f4`, `RxSMS_NotiIncomingMsg` `0x49524`; `requestSendSmsExpectMore` `0x2ac60` | 4/6 EXEC deliver report with the cached TP id and RP cause map (0xd3/0xd4/0xd5/other); immediate success when nothing is pending. 26 logs "Not Use" and never completes (libsecril-shim rewrites it into 25) |
| 89 / 90 / 91 | `requestGetGsmBroadcastSmsConfig` `0x2b808`, `addCbChannelFilter`, `TxSMS_SetCBConfiguration` `0x4b1a8` | `ril_cb.c` channel bitmaps and activation payload selection |
| NITZ | `RxMISC_ResTimeInfo`, `updateNitzTime`, timezone table `0xb00c4` (234 MCC entries) | 10/05 NOTI -> `UNSOL_NITZ_TIME_RECEIVED`, including the MCC 250 / Moscow rule |
| STK | `ipc_recv_sat` `0x3c7f0`, `RxSAT_ProactiveCommand` `0x5a868`, `satk_process_proactive_cmd` `0x59bbc`, `satk_find_*`, `setRadioState` replay at `0x24db0` | 14/03 indications: buffered until SIM_READY then replayed; D0 length/tag/text-id validation with internal TERMINAL RESPONSE 0x32; MORE TIME answered locally; SET UP EVENT LIST kept in the RIL; BIP 0x40-0x44 answered 0x30; icon/alpha check; REFRESH reset -> `UNSOL_SIM_REFRESH {2,0}`; others -> `UNSOL_STK_PROACTIVE_COMMAND` (lowercase hex); 14/03 RESP and 14/02 NOTI 90 00 -> `UNSOL_STK_SESSION_END`. Host-tested only: the modem sends SAT traffic only at cold boot, which the bind-mount method cannot reach. The SET UP EVENT LIST internal request to the modem is not reproduced |

### Calls and SMS on the device (2026-12-04)

Verified by the user on the GT-N7000 with the reconstruction bind-mounted:
an incoming SMS was delivered and acknowledged (4/6 deliver report, < 1 s);
an incoming call rang (`UNSOL_CALL_RING`), was answered and became ACTIVE; an
outgoing call completed DIAL in 50 ms and went DIALING -> ALERTING -> ACTIVE,
matching the stock call trace. Call audio worked in both directions.

| Area | Stock evidence | Change |
|---|---|---|
| DIAL | `requestDial` `0x258d0`, `TxSS_SetUUSString` `0x540a0` | libsecril-shim always passes a zeroed `RIL_UUS_Info`; stock then sends 12/0b SET {type+1, dcs, 0, len, data} (132 bytes) and ignores its result before the 2/01 originate. Reproduced with a stage whose failure or timeout advances (`ignore_error`); the 2/05 call-status wait is a third stage. CLIR 0 uses the SET_CLIR cache (context `0x780`) |
| Call audio | `StartMulticlient` `0x1db30`, loop `0x1d4ec`, `RIL_onMultiClientRequestComplete` `0x1dc0c`, `requestOEMHookRaw` `0x31a30`, `requestOemSound` `0x32500`, `TxSND_*` `0x5414c`-`0x5446c` | `ril_multiclient.c` serves abstract socket `@Multiclient` (20 clients, 4-byte BE length + Parcel {59, token, len, bytes}; reply {0, token, error[, len, data]}). OEM function 8: volume 9/01, audio path 9/03, clock 9/09 EXEC, mute 9/02, get mute, two-mic 9/0b. Without it the audio HAL's `ril_connect()` fails, it leaves its mutex locked, and audioserver is aborted by TimeCheck on every call |
| LAST_CALL_FAIL_CAUSE | `requestLastCallFailCause` `0x26030` returns 8 bytes | libsecril-shim truncates the reply to 4 bytes, which this libril rejects (`responseLen % sizeof(int) != 0` test is inverted), so RILJ sees error 66 with stock and reconstruction alike |

| Call notifications | `RxSND_NotiRingbackToneCtrl` `0x54768`, `RxSS_SupSvcNotify` `0x534f4`, `ConvertToRilSuppSrcCode` `0x48874`, `RxSAT_NotiCallControlResult` `0x5a5f4` | 9/0a NOTI -> `UNSOL_RINGBACK_TONE` (int payload[0]). 12/06 NOTI -> `UNSOL_SUPP_SVC_NOTIFICATION` (20-byte record): codes 2 and 4..10 are MO {0, table[code]}; 0x33, 0x35, 0x36 and 0x61..0x67 are MT {1, table[code]} with number/TON from payload[4..] when payload[1] == 0; 1, 3, 0x31, 0x34 are not reported; 0x32 -> `CALL_STATE_CHANGED` (stock gates it on a call-list flag at context `0x706`, and also keeps payload[1] and a decoded USSD string for the call list, which is not reproduced). 14/0a NOTI -> Samsung UNSOL 11003 as lowercase hex; this libril has no handler for 11003 and drops it, as it does for stock. On the device (3 outgoing calls, one put on hold): `UNSOL_RINGBACK_TONE` reached Telephony (`MSG_RINGBACK_TONE`), 11003 was emitted once per call and dropped by libril, and the network sent only 12/06 code 1 (no notification, as in stock). The MT/MO notification records are host-tested only |

Not reproduced yet: other 9/xx sound notifications, multiclient unsolicited
responses (11000 range), OEM sound sub-commands 7/8/9/14.
Not yet verified on the device: call forwarding/barring queries, STK.
