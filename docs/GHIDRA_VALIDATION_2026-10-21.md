# Direct Ghidra validation — 2026-10-21

## Scope and reproducibility

The analyzed artifact is `../libsec-ril.so`, SHA-256
`f645922bc4b2d67082aa9e2c43c932062199ab36d7d26e07163f786cedf549e1`.
Ghidra 12.1.4 imported it as ARM32 little-endian. The program image base is
`0x10000`, so a binary virtual address such as `0x2a810` is selected in the
Ghidra project as `0x3a810`.

The REA Ghidra provider completed import/analysis but its bridge could not bind
the sandboxed Unix socket (`java.net.SocketException: Operation not permitted`).
The same Ghidra installation was therefore invoked directly with the checked-in
`../tools/DecompileAddresses.java` helper and the reusable project
`/tmp/ghidra-projects/n8000db`. This document is direct static-analysis evidence,
not an REA Evidence ID and not hardware validation.

Example invocation:

```sh
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
XDG_CONFIG_HOME=/tmp/ghidra-config \
XDG_CACHE_HOME=/tmp/ghidra-cache \
_JAVA_OPTIONS= \
/home/asus/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless \
  /tmp/ghidra-projects n8000db -process libsec-ril.so -noanalysis \
  -scriptPath /home/asus/ril-rebuild/input/tools \
  -postScript DecompileAddresses.java 0x3a810
```

## Validated implementation points

| Area | Original addresses | Static observation used by the implementation |
|---|---|---|
| Entry/startup | `RIL_Init 0x247c0`, `Modem_Boot 0x22678`, `start_cp_boot 0x6bf88`, `StartRXReader 0x222fc` | v7 callback table at `0xaa368`; boot node `/dev/umts_boot0`; three-second wait; up to 20 `ioctl(0x6f27)` polls at 500 ms; state 4 is ready; IPC/RFS nodes are opened O_RDWR and monitored with select plus the uevent socket. The reconstruction returns an error instead of reproducing the blob's process exit after exhaustion. |
| Stream framing | `processIPC 0x20aac`, `processRFS 0x20c88` | IPC frames use a little-endian 16-bit total length and support fragmented/coalesced input; RFS uses a little-endian 32-bit total length. |
| SMS submit | `requestSendSMS 0x2a810`, `getUserDataHeaderInfo 0x2a4e0`, `TxSMS_ExecSendMsg 0x4a68c`, `RxSMS_NotiSendMsg 0x496f4` | `4/1/EXEC`; network/message-type/combined-length fields; GET acknowledgement followed by SET result; result contains little-endian status, message reference and ACK PDU. |
| Current calls | `requestGetCurrentCalls 0x257c4`, `TxCall_GetCallList 0x4cf24`, `RxCall_CallList 0x4c244`, map helpers `0x4d5bc`–`0x4d6c0` | `2/6/GET`; count followed by variable records; stable modem-call-ID to one-based RIL index map; response is an array of pointers to legacy call structures. |
| Originate/hangup | `requestDial 0x25890`, `requestDialEmergency 0x25c20`, `requestHangup 0x25e50`, `TxCall_ExecOriginate 0x4cdec`, `TxSS_SetManageCall 0x4d150` | Originate payload is fixed at 92 bytes with call type, CLIR, number, TOA and extension; normal dial and hangup wait for call-status SET after their first response. |
| Additional call control | `requestHangupWaitingOrBackground 0x26060`, `requestHangupForegroundResumeBackground 0x2632c`, `requestSeparateConnection 0x2660c` | The normal branches use manage-call operations 1, 2 and 5 respectively. The first two then wait for call-status SET; separate connection includes the mapped modem call ID. Blob branches that depend on richer cached call state remain documented as partial. |
| Call failure cache | `requestLastCallFailCause 0x26030`, `RxCall_CallStatus 0x4c8c8` | Call-status payload offsets four/five select the primary RIL failure cause and, for classes 0/1/9, the extended cause. The exact tables were read from original `.rodata` at `0x94b28` and `0x94b58`; request 18 returns both cached integers. |
| Registration/operator | `RxNET_ResNetworkRegistration 0x4e350`, `RxNET_ResCurrentPLMN 0x4e670`, `Act_Ipc2Ril 0x504e4` | Voice/data use `8/5/GET` with domains 2/3; exact eight-entry registration map and access-technology conversion; current PLMN is `8/3/GET` and uses the six-digit numeric field with `#` padding removed. |
| Data wrappers | `requestLastDataCallFailCause 0x332c8`, `requestDataCallList 0x333b0` | Thin wrappers dispatch to the GSM/PDP implementations below on this binary. |
| PDP list/cache | `requestLastPDPFailCause 0x33ec0`, `requestPDPContextList 0x341b0`, `RxGPRS_ResPDPActDeact 0x43688`, `RxGPRS_ResIPConfiguration 0x42fc4`, `ipc_recv_gprs 0x3c4c4` | List request is `13/4/GET`; response payload is count plus `{cid,active}` pairs and always returns three 36-byte ARM v6 records. IP configuration arrives separately at `13/9/SET`; call status is `13/16/SET`. |
| PDP setup transaction | `requestSetupDataCall 0x331c0`, `requestSetupDefaultPDP 0x337ac`, Tx helpers `0x439c8`, `0x43a84`, `0x43d00`, Rx IP config `0x42fc4`, Rx call status `0x43290` | GSM radio technologies `{1,3,4,5,11,12,13,17}` enter this path. State sequence is optional deactivate `13/4/SET → GET`, deactivate status `13/16/SET`, port list `13/17/SET → GET`, PDP define `13/1/SET → GET`, activate `13/4/SET → GET`, final call status `13/16/SET`; IP configuration arrives independently as `13/9/SET`. The protocol transaction is implemented, but CDMA setup and kernel rmnet/ioctl configuration are not. |
| Setup payloads | Tx define `0x439c8`, activate/deactivate `0x43a84`, port list `0x43d00` | Port list is 804 bytes: `{2,4}`, LE16 ports `{22,23,135,445}` at offset 2 and flag byte 402. Define is 127 bytes: `{1,cid,pdp_type}`, APN at offset 3 (100-byte bound), with PDP type `IP=2`, `IPV6=5`, `IPV4V6=6`. Activation is 104 bytes: `{1,cid,flags}`, username at 6, password at 38, auth at 102; deactivation changes byte 0 to zero. |
| Setup result/cache | `RxGPRS_ResIPConfiguration 0x42fc4`, `RxGPRS_ResCallStatus 0x43290`, `FailCause_Ipc2Ril 0x52158`, `setSuggestedRetryTime 0x5230c` | IP notification fields used are CID/flags at 0/1, IPv4 address/DNS at 3/7/11, IPv6 address/DNS at 27/59/75. Call status is `{cid,status,fail}` and returns one ARM32 v6 data-call record. The reconstructed retry value is `-1`: stock's 10-second branch additionally requires a three-byte `SecNativeFeature` carrier match, which this standalone library does not provide. |
| IPC matching/reconnect | `WaitForExpectedCmd 0x2191c`, `IPC_send_singleIPC 0x20a08`, `__IPC_send_singleIPC 0x209a4`, `StartRXReader 0x222fc` | The stock waiter directly checks group/index/type and generic error, not the sequence header. The reconstruction additionally rejects a nonzero mismatched `aseq` while accepting zero for stock compatibility. Transport loss immediately fails the active request with `RADIO_NOT_AVAILABLE`; the reader keeps its two-second reopen loop. |
| Unsolicited call/network/data | dispatchers `ipc_recv_call 0x3c30c`, `ipc_recv_network 0x3c61c`, `ipc_recv_gprs 0x3c4c4`; handlers `RxCall_CallStatus 0x4c8c8`, incoming `0x4cb64`, waiting `0x4cc0c`, registration `0x4e350` | `2/5/SET` emits call-state-changed. `2/2/SET` and `2/9/SET` emit call-ring followed by call-state-changed. `8/5/SET` emits voice-network-state-changed. Unmatched `13/16/SET` emits the cached three-record data-call list; packets consumed by an active request are not routed twice. |
| Incoming SMS | `ipc_recv_sms 0x3c6e8`, `RxSMS_NotiIncomingMsg 0x49524` | For `4/2/SET`, payload byte 0 must be 2; byte 1 selects delivery (1) or status report (2), byte 5 is PDU byte length, and bytes start at offset 6. The callback payload is uppercase hexadecimal. Cell broadcast remains unsupported. |
| SIM lock info | `requestGetLockInfo 0x29108`, Tx `0x46350`, Rx `0x483c8` | Request 10014 sends `5/8/GET` with two selector bytes derived from two input integers. The response consumes four bytes after the SIPC header, widens them to four integers, and completes with 16 bytes. |
| RFS dispatcher | `processRFS 0x20c88`, `ipc_recv_rfs 0x3ce20` | Frame is `{u32le total_length, opcode, sequence, payload}`. The switch is exact for opcodes 1–21: NV read/write, file read/write/seek/close, put/get/rename/info/delete, directory make/remove/open/read/close, open/truncate/info-by-handle/create, and NV-write-all. Only parsing/classification is implemented; filesystem/NV execution and confirmation transmission remain unsupported. |

## Validation status

The enabled request/codec paths above have bounded host fixtures in
`tests/test_sipc4.c`, including a pseudo-terminal request-27 exchange with a
wrong sequence, interleaved IP notification and final status. The boot routine
was not executed against a device. `make clean && make test` and the ASan/UBSan
build pass. An ARM32 Android ELF also links against the supplied LineageOS
Clang/Bionic objects. No GT-N8000 modem was opened, booted, flashed or otherwise
accessed, so behavioral validation remains static and fixture-based rather than
device-verified.
