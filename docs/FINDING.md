# Finding: remote heap out-of-bounds write in the bundled H.264 decoder (OpenH264) via a crafted SVC slice

**Product:** Webcam for Minecraft — `webcam-fabric-4.4.1-1.21.11.jar` (DimasKama)
**Severity:** High · **Confidence:** High · **CWE:** CWE-787, CWE-122
**Status:** confirmed on `linux-x64` + `windows-x64`, standalone and live in-game (JVM kill); command execution demonstrated live with a known heap delta
**Affected interface:** `VideoS2CPacket` → `DisplayingVideo.acceptVideoPacket(byte[])` → `H264Decoder.decodeRGBA(byte[])` → JNI `decodeRGBA0` → `libjavah264.so` / `javah264.dll` (bundled OpenH264, `openh264-sys2 0.8.1`, upstream `c2e7c4a3`, post-v2.6.0)
**Artifact:** `webcam-fabric-4.4.1-1.21.11.jar`, 90,974,523 bytes, sha256 `658504098e57d25716063d67fc874df6af0ecf15074f85efa763630369fa6087`
**Natives:** `natives/linux-x64/libjavah264.so` (`805830c4c0aa9467c7b2747d632a2011f0915fda8b92d43e9522991692a49234`, verified crashing), `natives/windows-x64/javah264.dll` (`53a2473faae10498dba55b4b8d3b2c2a772ad7229f629cb5066e90574da38acd`, verified crashing). `natives/windows-x64/javah264.dll` is byte-identical in the later `webcam-fabric-4.4.1-26.4` build; all five natives are built from the same source.

---

## 1. Summary

The mod ships a native H.264 decoder (Cisco OpenH264, vendored through `openh264-sys2 0.8.1`). Untrusted H.264 bytes arriving over the network are handed straight to it with no validation. A **single Annex-B stream** — one AVC IDR slice plus one SVC NAL type-20 extension slice that reuse the **same PPS id 0** but resolve to **different SPS geometries** — makes the decoder treat both slices as one access unit while the picture and per-macroblock arrays are sized from the first slice's geometry. The extension slice then continues at an attacker-chosen `first_mb_in_slice`, so per-macroblock arrays are written far past their heap allocations:

* `pCurDqLayer->pSliceIdc[first_mb]` — a 4-byte store **1,777 bytes past a 283-byte heap block** (`decode_slice.cpp:1599`, ASan);
* `pCurDqLayer->pNzc[first_mb][0..23]`, `pIntra4x4FinalMode`, `pIntraPredMode`, `pScaledTCoeff`, … — further stores thousands of bytes past their allocations (in the live Windows client the first faulting instruction is the 24-byte zeroing of `pNzc[4095]`);
* `pDec->pData[0/1/2]` — I_PCM macroblocks copy 384 attacker-controlled bytes per macroblock to attacker-positioned offsets from the picture buffer (the basis of the control-flow hijack).

Against the **untouched shipped jar** the 2,721-byte stream `poc/svc25.264` aborts the JVM deterministically on Linux: `SIGSEGV (SEGV_ACCERR)`, exit 134, 3 of 3 runs in the docker testbench (`evidence/standalone/run1..3.log`) and re-verified on 2026-12-22 (`evidence/standalone/rerun-2026-12-22.log`). On Windows the same corruption faults in `javah264.dll` directly (`EXCEPTION_ACCESS_VIOLATION` at `javah264.dll+0x92bc4` in the live client) or later during `destroyDecoder0` (`+0x59f10`, `Poc2.close()`).

**Attack path (near-universal):** any broadcasting player (default `webcam.broadcast = true`) sends `VideoC2SPacket(NalUnit)` over UDP; the mod's server (`WebcamServer`) relays `nal()` unchanged into `VideoS2CPacket(source, nal)` to every viewer within `max_display_distance` (default 100 blocks) in the same level; the client's `DecryptDecodeInboundS2CHandler` → `DisplayingVideoManager.onVideoPacket` → `VideoPacketBuffer` → `DisplayingVideo.acceptVideoPacket(byte[])` → `synchronized(decoder) decoder.decodeRGBA(bytes)` with no bounds or geometry validation. A malicious client on a server (or any hostile server) therefore crashes/corrupts every connected player's JVM.

---

## 2. Root-cause analysis

### 2.1 Decoder configuration: target layer 0 only
`Java_ru_dimaskama_javah264_H264Decoder_createDecoder0` sets `uiTargetDqLayer = 0`, `eEcActiveIdc = ERROR_CON_DISABLE (0)`, `bParseOnly = 0`, `num_threads = 0`. `GetTargetDqId()` therefore returns 0 and only NALs with `uiLayerDqId == 0` are reconstructed (`CheckSliceNeedReconstruct`). The trigger lives at dependency 0.

### 2.2 Same PPS id, two SPS geometries → one AU, two geometries
* `ParseSliceHeader` resolves an extension slice (`nal_unit_type 20`) through `pPps = sPpsBuffer[pps_id]`, then `pSubsetSps = sSubsetSpsBuffer[pPps->iSpsId]`, `pSps = &pSubsetSps->sSps` (`decoder_core.cpp:978`). A plain AVC slice with the same `pics_parameter_set_id` resolves through `sSpsBuffer[sps_id]` instead. Both exist for id 0.
* `CheckAccessUnitBoundary` (`au_parser.cpp:495`) splits access units. With identical `dependency_id`, PPS id, `frame_num`, `quality_id`, `temporal_id`, `nal_ref_idc`, `idr_flag`, `idr_pic_id` and POC, no boundary is declared and the extension slice is appended to the base AU. (`CheckAccessUnitBoundaryExt` additionally `memcmp`s the two `SSps` structs, but the normal path only reaches the compact `CheckAccessUnitBoundary`.)
* `first_mb_in_slice` is not compared (multi-slice support), so a value beyond the AU's macroblock count is accepted as long as it is `< slice SPS total − 1` (`WELS_CHECK_SE_UPPER_ERROR` in `ParseSliceHeaderSyntaxs`). The parser itself allows values up to 36863.
* `InitConstructAccessUnit` → `WelsDecodeInitAccessUnitStart` sets `ctx->pSps = pNalUnitsList[uiStartPos]` (the base IDR) and, on a new sequence, `AllocPicBuffOnNewSeqBegin` → `SyncPictureResolutionExt(16×4 MB = 256×64)` → `InitialDqLayersContext` allocates `sMb.pSliceIdc` (a 283-byte block, ASan), `pNzc`, `pIntra4x4FinalMode`, `pIntraPredMode`, … for **64 MBs**.
* The extension slice is decoded with its own geometry (subset SPS `16×257` = 4,112 MBs). `WelsDecodeSlice` stops only at `iNextMbXyIndex >= kiCountNumMb` where `kiCountNumMb = pSliceHeader->pSps->uiTotalMbCount` (**4,112**, not 64) — the guard at `decode_slice.cpp:1589`. Macroblock 4095 is parsed and `pCurDqLayer->pSliceIdc[4095] = iSliceIdc` (`decode_slice.cpp:1593`) plus the per-MB writes land far beyond the 64-entry arrays.
* `CheckIntegrityNalUnitsList` sets the sequence-interval width/height from `pNalUnitsList[uiEndPos]` (the *last* NAL of the AU), so the SVC height is what the width gate below compares against.

### 2.3 Why the SVC width check does not save it
`WelsTargetSliceConstruction` rejects a slice when `iCurLayerWidth != iCurSeqIntervalMaxPicWidth` (`ERR_INFO_WIDTH_MISMATCH`). The PoC keeps the crafted geometry at the **same width** (16 MBs) and varies only the height (`16×H`), passing the gate and preserving the one-AU path. (An extension SPS of a different width is rejected early — negative result.) Height is limited by the level limit to 543 macroblock rows (8688 MBs) for level 5.2, and 544 is rejected.

### 2.4 Damage sites (verified on the shipped Windows DLL and under ASan)

| Order | Site | Store | Target |
|---|---|---|---|
| 1 | `pCurDqLayer->pSliceIdc[iNextMbXyIndex]` — `decode_slice.cpp:1593` | 4 bytes | 283-byte `sMb.pSliceIdc[]` block |
| 2 | `ST32(&pCurDqLayer->pNzc[iMbXy][0..20], 0)` at slice `first_mb` — live crash at `javah264.dll+0x92bc4` | 24 bytes | 1,536-byte `pNzc[]` block |
| 3 | `pCurDqLayer->pIntra4x4FinalMode[iMbXy][g_kuiScan4[i]]` (`decode_slice.cpp:490`) | 1 byte | 1,024-byte block |
| 4 | `pIntraPredMode[g_kuiScan8[i]]` — `ST32(&pIntraPredMode[iMbXy][0], …)` (`:496`) | 1–4 bytes | 512-byte block |
| 5 | `pScaledTCoeff` memoised / residual coefficients | 768 bytes per MB | 49,152-byte block |
| 6 | I_PCM payload via `pDec->pData[0/1/2]` | 384 bytes per MB | picture buffer + beyond |

Index and offset are attacker-controlled through the subset-SPS height and `first_mb_in_slice`. The full catalogue of 15 written `SDqLayer` arrays, their element sizes and value control (measured with JNA read-back on the shipped DLL) is in §5.

The general index addressing is `a_X + k*E_X` for `k = first_mb .. min(16H, 8688) − 1`, with `E_X` the element size (4 for `pSliceIdc`, 24 for `pNzc`, 16 for `pIntra4x4FinalMode`, 8 for `pIntraPredMode`, 768 for `pScaledTCoeff`, 1/2 for the flag and QP arrays). For I_PCM macroblocks the pixel write is
`pData[0] + 5120·(k/16) + 16·(k%16) + 320·r` (16 bytes per row `r = 0..15`), with `pData[1] = pData[0] + 33264`, `pData[2] = pData[0] + 43504` constant across launches (20/20).

---

## 3. PoC files

| File | Size | SHA-256 | Purpose |
|---|---|---|---|
| `poc/svc25.264` | 2,721 B | `d024a689eaf10b644024a0434570143ea1ec8e600d65ef794420bd6c43948be5` | crashing stream (standalone) |
| `poc/t2.264` | 2,685 B | — | 256×64 baseline stream it is sliced from |
| `live/payloads/var_256_4095.264` | 130 B | `4c2160b919e34894e8bae66441d43f1c70ea222a1df1ef4ad7c9a5c5c98446a8` | wire-sized live payload |
| `live/payloads/svcsmall.264` | 128 B | `4f267f30c36894c6977cc61b63f600ab2994c0fb787b555810cadddbd5788fcd` | 16×64 / `first_mb 1023` variant (killed the victim twice) |
| `live/payloads/b256x64_base.264` | 658 B | `9340ae52958e5433ffd84683c0c1d40fee9d06633cd708473ec1eff4acb487f9` | 256×64 baseline frame for the small payloads |

Structure of `live/payloads/var_256_4095.264` (and, with other numbers, `poc/svc25.264`):

1. `SPS` id 0 — 256×64 (`16×4` MBs), profile 66 (`sSpsBuffer[0]`)
2. `PPS` id 0 — `sps_id 0`
3. `SUBSET SPS` id 0 — profile 83, 256×4112 (`16×257` MBs), slice-header-restriction flag 1 (`sSubsetSpsBuffer[0]`)
4. `IDR` slice — pps 0, `first_mb 0`, covers the 64-MB picture
5. NAL type 20 — extension header `40 80 04` (idr, `no_inter_layer_pred_flag 1`, dependency 0, quality 0), same pps 0, `first_mb_in_slice = 4095`, I-slice, one I_NxN macroblock

Regenerate with `poc/mkpoc25.py` (2,721 B, from `poc/t2.264`) and `live/mkpoc_live.py` (130 B, from `live/payloads/b256x64_base.264`, arguments `256 4095`). Both reproduce the hashes above byte-for-byte.

Wire envelope: `NalUnit(int seq, short len, byte[] data)`; `VideoPacketBuffer` delivers a packet whose `seq` skips ahead immediately (no reorder wait), so a single crafted packet is enough. The stored packet is re-emitted unchanged by the server relay.

---

## 4. Reproduction

### 4.1 Standalone, untouched shipped jar (Linux x64, Docker)

Container `eclipse-temurin:21-jdk` (OpenJDK 21.0.13.1, Debian), the jar bind-mounted read-only as `orig.jar`, harness compiled against it:

```bash
docker run --rm -v "$PWD:/w" eclipse-temurin:21-jdk \
  bash -c 'cd /w && javac -cp orig.jar Poc2.java && java -cp orig.jar:. Poc2 t2.264; echo BASELINE_EXIT=$?; java -cp orig.jar:. Poc2 svc25.264; echo CRASH_EXIT=$?'
```

(`$PWD` is the folder holding `orig.jar` = a copy of the shipped `webcam-fabric-4.4.1-1.21.11.jar`, `Poc2.java`, `t2.264` and `svc25.264`.)

Observed (`evidence/standalone/rerun-2026-12-22.log`):

```
decode -> 256x64 ts=0 len=65536
decode2 -> 256x64
BASELINE_EXIT=0
#  SIGSEGV (0xb) at pc=0x000077111c3a5e10, pid=55, tid=56
# Problematic frame:
# C  [libjavah264.so+0xd5e10]
CRASH_EXIT=134
```

Earlier runs (`evidence/standalone/run1..3.log`) hit `+0xd5e10` once and `+0xdade8` twice — classic heap-corruption behaviour on a different allocator/build layout.

### 4.2 ASAN-instrumented OpenH264 with the jar's exact settings

```
==1==ERROR: AddressSanitizer: heap-buffer-overflow ... WRITE of size 4 at 0x51200000114c
  #0 WelsDec::WelsDecodeSlice(...) decode_slice.cpp:1599
0x51200000114c is located 1777 bytes after 283-byte region [0x512000000940,0x512000000a5b)
  ... InitialDqLayersContext decoder_core.cpp:1579  <-- pCtx->sMb.pSliceIdc[]
SUMMARY: AddressSanitizer: heap-buffer-overflow ... decode_slice.cpp:1599
```

(`evidence/standalone/asan_shipped.log`; the line number is the upstream `c2e7c4a3` source of `openh264-sys2 0.8.1`.)

### 4.3 Windows native (`javah264.dll`), standalone

`evidence/standalone/windows_run_stdout.log` and `hs_err_windows_pid87948.log`: `decodeRGBA` returns null twice, then

```
EXCEPTION_ACCESS_VIOLATION (0xc0000005)
Native frames: ntdll.dll -> ucrtbase.dll -> javah264.dll+0x59f10 (H264Decoder.destroyDecoder0)
```

The corruption is real: the decoder survives two calls but faults in `destroyDecoder0` while freeing the damaged heap.

### 4.4 Harness (`poc/Poc2.java`)

```java
H264Decoder d = H264Decoder.builder().flushBehavior(H264Decoder.FlushBehavior.NoFlush).build();
DecodeResult r = d.decodeRGBA(bytes);      // crash / corrupt
DecodeResult r2 = d.decodeRGBA(bytes);     // second frame
d.close();                                  // Windows standalone: faults here after corruption
```

---

## 5. Write primitives and exploitation (Windows x64 `javah264.dll`)

The extension slice's correctly-decoded macroblocks each write a full set of per-MB arrays. 15 of the 25 `SDqLayer` per-MB arrays are written at `a_X + k*E_X` for every `k` from `first_mb` to `min(16H, 8688) − 1` (`pSliceIdc` 4 B, `pCbp`/`pChromaPredMode`/`pLumaQp`/`pChromaQp`/flags 1 B, `pNzc` 24 B, `pScaledTCoeff` 768 B (zeroed + coefficients), `pIntra4x4FinalMode` 16 B, `pIntraPredMode` 8 B), plus `pDec->pMbType[k]` and the picture pixels via I_PCM (384 attacker bytes per MB). The remaining 10 arrays are not written by this slice type. Values are partly controlled: macroblock type, intra modes, CBP, QP, coefficient levels.

Two routes were validated end-to-end on the shipped DLL and in the live client:

* **S1 — `WelsLog` callback hijack.** `ctx+0 = pfLog`, `ctx+8 = pLogCtx`. A 16-byte I_PCM row can overwrite both; `WelsLog` then calls `pfLog(pLogCtx, level, tag, va_list)` inside the same `decodeRGBA0`. Verified with marker values in `RAX`/`RCX` and RIP at the indirect call (`javah264+0x3f47d`) in 4/5 layouts where the I_PCM grid reached `ctx`. It needs an absolute pointer for `pLogCtx`.
* **R2 — `pGetI16x16LumaPredFunc[6]` hijack (address-free command pointer).** `ctx+325624` holds slot 6 of the I16 luma predictor — the DC_128 mode the decoder forces for a single I16 mode-2 MB. An I_PCM MB at index `kp` writes 16-byte rows at `pData[0] + 5120·A + 16·X + 320·r`; one row overwrites `ctx+325624` with `ucrtbase!system` while row 0 of the same MB holds the command string at `pPred(kp)`. A following single I16 mode-2 MB at the same `kp` calls `system(pPred)` — the argument is the decoder-computed pixel pointer, so no heap address is needed for it. Two live clients were compromised this way (marker files written by `cd>m1` / `echo>m1`).

The limiting factor is the heap layout: `ctx − pData[0]` (delta) for a freshly created decoder is a different value on every launch. In 176 fresh live clients, 352 buffer deltas were all distinct (range −2.5 GB … +3.8 GB); only 7 buffers fall inside the 2.78 MB I_PCM luma window (`H ≤ 543`), and 6 of 176 decoders (3.4%) are on the luma grid for `ctx+325624`.

![Live heap layout](../images/fig-delta.png)

---

## 6. Impact

* **Availability:** one crafted frame kills the client's JVM (SIGSEGV on Linux, access violation on Windows) — joining a malicious server, or one malicious broadcaster on a shared server, is enough; the server relays the same NAL to every viewer.
* **Memory corruption:** writes are attacker-positioned (subset-SPS height + `first_mb_in_slice` select the index; I_PCM payload supplies bytes). On the release build early stores silently land in adjacent heap chunks; the fault occurs only when the walk reaches an unwritable page. On Windows the corruption already manifests in `free()` / a later allocation.
* **Command execution:** demonstrated live on Windows x64 with a known delta (heap layout read by a diagnostic mod); probing the same address without a leak succeeds on ~3.4% of fresh decoders per slot (`I16_6`), up to ~4% with three slots. The module bases are boot-stable on the tested host (`javah264` `7ff8214e0000`, `ucrtbase` `7ff87d250000`, `kernel32` `7ff87f310000`, 176/176 live runs), so a brute-force over a small base set and retries is feasible but not yet a no-leak exploit.
* **Scope:** the vulnerable code is OpenH264 itself, not mod glue — every client decoding video is exposed (the decoder is also used for locally streamed webcams).

---

## 7. Remediation

1. **Decoder root cause.** `WelsDecodeSlice` / `WelsTargetSliceConstruction` must bound per-MB writes by the geometry the arrays were allocated for (the AU's first-NAL SPS), not the slice's own `pSps->uiTotalMbCount`; and `CheckAccessUnitBoundary` should treat an SVC slice whose SPS geometry differs from the active layer's as a new access unit. A minimal guard: require `first_mb_in_slice < AU SPS uiTotalMbCount`.
2. **Upstream status (re-checked 2026-12-22).** `openh264-sys2 0.8.1` pins OpenH264 at `c2e7c4a3` (4 commits after v2.6.0). v2.7.0 (`1bca6231`) and master (`d6f1960c`, 2026-12-16) still contain the same decoder path: ASan and -O2 builds of both `c2e7c4a3` and `d6f1960c` report the same write for `svc25.264`, `svcsmall.264` and `var_256_4095.264`, and dump core without ASan. PR #3956 ("allocate enough space for all slices") is an encoder buffer fix; #3944 is parse-only-mode scratch buffer hardening — neither touches this path. No CVE/advisory covers it; the nearest public report is `cisco/openh264#4080` (SVC direct-mode / colocated-picture overflows in B-slice decode, open). The earlier crate bump to `0.9.x` is therefore not a fix on its own.
3. **Defence in depth in the mod.** Before `decodeRGBA`, reject an SVC NAL whose PPS resolves to a different SPS geometry than the AU's active SPS / whose `first_mb_in_slice` is not below the AU's macroblock count; and raise Netty's UDP receive allocator (`FixedRecvByteBufAllocator(2048)` by default) or enforce a datagram size limit so legitimate large frames are not silently truncated.
4. **Regression fixture.** Ship `poc/svc25.264` and `live/payloads/var_256_4095.264` as test vectors for `H264Decoder.decodeRGBA` on every bundled native.

---

## 8. Validation limits

* Fully reproduced on `linux-x64` (testbench) and `windows-x64` (standalone and live). `linux-aarch64`, `mac-x64`, `mac-aarch64` are the same upstream source, expected affected, not tested.
* Exercised through the jar's public `H264Decoder` API in a standalone JVM **and end-to-end in a live Minecraft 1.21.11 client** (victim JVM killed in `H264Decoder.decodeRGBA0` via `javah264.dll`, 2026-12-18 and re-run 2026-12-22).
* Command execution was proven with the delta measured from the victim by an observer mod (`wc-spy`); a no-leak blind variant is estimated at a few percent per fresh client, not yet observed live.
* The 2,721-byte standalone PoC does not survive the mod's UDP path: Netty 4.2.7's `FixedRecvByteBufAllocator(2048)` truncates datagrams larger than 2048 bytes, and the C2S envelope is `52 + data` bytes (S2C `~88 + data`), so data must be ≤ 1,996 bytes (C2S) / ≤ ~1,960 bytes (S2C). That is why the live payload is 130 bytes.

---

## 9. Negative results / coverage notes

* **SVC dependency 1 rejected:** a textbook dep-1 enhancement slice over an AVC base frame does not reach reconstruction with the shipped `uiTargetDqLayer = 0` (dep ≥ 1 NALs are skipped by `CheckSliceNeedReconstruct`). Hence the dep-0 construction.
* **Width gate:** a subset SPS of different width is rejected early with `ERR_INFO_WIDTH_MISMATCH`; only same-width/different-height geometry reaches the corruption.
* **Config independence:** target layer 0 and 0xFF, EC 0 and 1 — all four report the identical first fault under ASan (same address, 1,777 bytes past the same block).
* **Height limit:** 543 macroblock rows (8,688 MBs) accepted; 544 rejected by the level check.

---

## 10. Dead ends worth knowing

* Replacing `sSpsBuffer` members in place does not change the outcome; the base IDR must be plain AVC so the first NAL is sized for 64 MBs.
* An I_PCM row holds 16 bytes; when it overwrites an 8-byte function pointer at row offset 8, the command string in the same row is limited to 7 characters + NUL (`echo>m1`, `cd>m1`).
* Misses are not free: with a wrong delta the I_PCM row writes outside the 61 KB picture chunk and the JVM crashes about half the time; H = `A + 1` (minimum height for the planned row) is safer than a fixed H = 543.

---

## 11. Evidence inventory

| Path | Purpose |
|---|---|
| `poc/svc25.264` | 2,721-byte crashing stream (sha256 `d024a689…48be5`) |
| `poc/mkpoc25.py`, `poc/bits.py` | generator — reproduces `svc25.264` byte-for-byte |
| `poc/Poc2.java` | harness driving the shipped `H264Decoder` API |
| `live/payloads/var_256_4095.264` | 130-byte live payload (sha256 `4c2160b9…46a8`) |
| `live/mkpoc_live.py`, `live/mkpoc_b.py`, `live/gen4.py`, `live/gen_pair.py` | wire-sized payload generators (crash, I16/I4x4/I_PCM macroblocks, R2 pairs) |
| `live/mods/` | attacker mod (`wc-atk` queue + the simpler `wc-exploit` trigger mod) and observer mod (`wc-spy`) |
| `evidence/standalone/run1..3.log` | testbench transcripts against the untouched jar, 3/3 SIGSEGV, exit 134 |
| `evidence/standalone/rerun-2026-12-22.log` | fresh re-run: baseline exit 0, `svc25.264` SIGSEGV exit 134 |
| `evidence/standalone/asan_shipped.log` | ASan report: `decode_slice.cpp:1599`, 1,777 bytes past a 283-byte block |
| `evidence/standalone/hs_err_windows_pid87948.log`, `windows_run_stdout.log` | Windows standalone crash in `destroyDecoder0` after heap corruption |
| `evidence/live/hs_err_pid185988.log` | live victim crash 2026-12-22 (`javah264.dll+0x92bc4`, `EXCEPTION_ACCESS_VIOLATION`) |
| `evidence/live/hs_err_pid97660.log`, `hs_err_pid102012.log`, `hs_err_pid141464.log`, `victim_hs_err_pid180324_gc_crash.log`, `victim_hs_err_pid181576_gc_crash.log` | earlier live kills (direct native fault and delayed GC-thread corruption) |
| `evidence/live/attacker_client.out.log`, `server_docker.log`, `spy-*.log` | attacker send, server relay, observer layout lines |
| `evidence/live/layout_live.tsv`, `analyze_live.out` | 176 fresh live decoders: deltas, reachable slots, module bases |
| `evidence/live/pair_A.264`, `pair_B.264`, `run.log`, `m1`, `SUCCESS.txt` | known-delta live command execution (2026-12-21) |
| `images/demo.gif`, `demo.mp4` | annotated live demo of the kill |

---

## 12. Live in-game PoC

Full walkthrough, scripts and evidence: [live/README.md](../live/README.md).

* **Server:** Minecraft 1.21.11 + Fabric + `webcam-fabric 4.4.1` in Docker (`eclipse-temurin:21-jdk`, UDP 25454 + TCP 25565), stock config.
* **Clients:** two vanilla 1.21.11 Fabric clients on Windows (`Victim` UUID `1c414de7-…`, `Attacker` UUID `8a416607-…`), same world, `client.json` with `show_webcams: true` on the victim and `show_webcams: false` on the attacker.
* **Trigger:** the attacker helper sends one `VideoC2SPacket(new NalUnit(1, payload))` over the normal authenticated, encrypted UDP channel.

**Kill (2026-12-18, 03:15:14 local):** 130-byte `var_256_4095.264`;
```
EXCEPTION_ACCESS_VIOLATION (0xc0000005) at pc=0x00007ff810d40d2d   [javah264.dll native code]
thread "Webcam Client #0"
  H264Decoder.decodeRGBA0 -> decodeRGBA -> DisplayingVideo.acceptVideoPacket
  -> VideoPacketBuffer.receivePacket -> DisplayingVideo.onVideoPacket
  -> WebcamClient.channelRead0 -> DecryptDecodeInboundS2CHandler.channelRead0
```
Server log: `Victim lost connection: Disconnected` / `Victim left the game`; the attacker stayed connected. A 128-byte variant (`svcsmall.264`, 16×64, `first_mb 1023`) killed the victim twice as well.

**Kill (2026-12-22, 01:07:57 local, re-run on the same payload):** `evidence/live/hs_err_pid185988.log`, `javah264.dll+0x92bc4` (`mov qword ptr [rbp], r13` zeroing `pNzc[4095]`), `siginfo: writing address 0x22af4c73078`, same `"Webcam Client #0"` stack; attacker log `01:07:57 sending seq=1 len=130`, `01:07:58 Victim left the game`.

**Command execution (2026-12-21, known delta 1,092,528):** `evidence/live/run.log`, `pair_A.264` (1,284 B) + `pair_B.264` (128 B); observer log `slot6=7ff87d32bae0`, `iMbH=277`, `R00=cd>m1`; marker `evidence/live/m1` (56 bytes, the victim's working directory). The victim JVM later crashed in a compiler thread (heap damage), after the command had run.
