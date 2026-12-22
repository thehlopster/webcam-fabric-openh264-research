# ![webcam-fabric 4.4.1 — remote heap out-of-bounds write in the bundled H.264 decoder](images/cover.svg "Research note / paper — 22 December 2026 — hlop")

<p align="center">
  <a href="docs/FINDING.md"><strong>Full paper</strong></a> &nbsp;·&nbsp;
  <a href="#abstract">Abstract</a> &nbsp;·&nbsp;
  <a href="#summary">Summary</a> &nbsp;·&nbsp;
  <a href="#impact">Impact</a> &nbsp;·&nbsp;
  <a href="#remote-code-execution">RCE</a> &nbsp;·&nbsp;
  <a href="#remediation">Remediation</a> &nbsp;·&nbsp;
  <a href="#contents">Contents</a>
</p>

<p align="center">
  <strong>One 130-byte H.264 frame sent by any broadcasting player kills every viewer's Minecraft JVM.</strong>
</p>

## Demo

[![Two Minecraft clients during the live run, with a synchronized event log](images/demo.gif)](images/demo.mp4)

<p align="center">
  <a href="images/demo.mp4"><strong>▶ Watch the MP4</strong></a> &nbsp;·&nbsp;
  <a href="images/demo-crash.png">Still of the crash</a>
</p>

A live run from 2026-12-22: two vanilla Minecraft 1.21.11 Fabric clients on a stock 1.21.11 Linux server with the unmodified `webcam-fabric-4.4.1-1.21.11.jar`. The attacker client carries a small helper mod (`live/mods/src/wc/atk/AtkMod.java`) that sends one `VideoC2SPacket(NalUnit(seq=1, 130-byte stream))`; the victim JVM dies the same second in `javah264.dll+0x92bc4` (see [live/README.md](live/README.md) and [evidence/live/hs_err_pid185988.log](evidence/live/hs_err_pid185988.log)).

## Overview

| Field | Details |
|:---|:---|
| **Product** | Webcam (`webcam-fabric-4.4.1-1.21.11.jar`), by DimasKama — [GitHub](https://github.com/DimasKama/Webcam), [Modrinth](https://modrinth.com/plugin/webcam-mod) |
| **Component** | bundled H.264 decoder `ru.dimaskama.javah264` (`openh264-sys2 0.8.1`, Cisco OpenH264 at `c2e7c4a3`, post-v2.6.0), native `libjavah264.so` / `javah264.dll` |
| **Artifact** | `webcam-fabric-4.4.1-1.21.11.jar` · 90,974,523 bytes · sha256 <code>658504098e57d257<wbr>16063d67fc874df6<wbr>af0ecf15074f85ef<wbr>a763630369fa6087</code> |
| **Class** | CWE-787 Out-of-bounds Write / CWE-122 Heap-based Buffer Overflow |
| **Severity** | **High** (remote, no privileges, victim only watches a video stream; live JVM kill confirmed, RCE primitive demonstrated with a known heap delta) |
| **Confidence** | Confirmed on `linux-x64` and `windows-x64`, standalone and end-to-end in Minecraft 1.21.11 |
| **Reported** | 2026-12-22 · hlop |
| **Status** | **Unfixed** in OpenH264 upstream (`cisco/openh264` master `d6f1960c`, 2026-12-16), no public advisory for this path |

## Abstract

Webcam is a Minecraft mod and plugin that lets players broadcast webcams over UDP, compressed with a bundled Cisco OpenH264 decoder (`javah264`). The decoder trusts the geometry of the H.264 stream it receives. A single extension slice (NAL type 20, SVC) that reuses the active `pps_id 0` while resolving, through a subset SPS, to the same width but a taller height than the base IDR, is appended to the same access unit. The decoder then allocates per-macroblock arrays for the base geometry (64 macroblocks) but walks them with the extension slice's macroblock limit (4,112) and an attacker-chosen `first_mb_in_slice`. The result is a linear heap out-of-bounds write in the native library: a deterministic JVM kill with a 2,721-byte standalone stream, a 130-byte wire payload that fits the mod's UDP datagram limit, live crashes of a world-connected Minecraft 1.21.11 client, and — with the heap delta known — a control-flow hijack that runs an attacker command via `pGetI16x16LumaPredFunc[6] → system`.

## Summary

A single crafted Annex-B H.264 stream of **130 bytes** sent by any broadcasting player over the mod's normal UDP channel crashes every connected viewer's Minecraft JVM with an access violation inside `javah264.dll` (OpenH264). It needs no server plugin, no special privileges and no victim interaction: the stock `WebcamServer` relays a broadcaster's `VideoC2SPacket` to every viewer in range byte-for-byte, and the client passes the NAL straight into `H264Decoder.decodeRGBA` without validating its geometry.

The bug is in the OpenH264 decoder. The extension slice (NAL type 20) reuses `pps_id 0` with an SVC subset SPS of the **same width** (`16 MB`) but a **larger height** (`16×257` instead of `16×4`). Because `CheckAccessUnitBoundary` does not compare `first_mb_in_slice` and `WelsTargetSliceConstruction` only gates on width, the extension slice is appended to the same access unit while the per-macroblock arrays (`sMb.pSliceIdc`, `pNzc`, `pIntra4x4FinalMode`, `pIntraPredMode`, …) stay sized for the 64-macroblock base SPS. Decoding the extension slice at `first_mb_in_slice = 4095` then writes per-macroblock arrays 4,032 macroblock entries past the 64-entry allocations.

## The issue in one picture

[![One access unit, two geometries](images/fig-au.png)](images/fig-au.png)

## Affected versions

* `webcam-fabric-4.4.1-1.21.11` — confirmed (Linux x64, Windows x64). The mod's source (`DimasKama/Webcam`) links the same `javah264` crate across the 4.4.1 builds; the bundled `natives/windows-x64/javah264.dll` is byte-identical in `fabric-4.4.1-26.4` (sha256 `53a2473f…38acd`).
* Any build that bundles `openh264` at `c2e7c4a3` or earlier than the slice-buffer fix. OpenH264 v2.6.0 and later are affected; the latest release (v2.7.0, `1bca6231`) and master (`d6f1960c`) still contain the same decoder logic.
* Server-side: none. The relay does not parse the bitstream.

## Quick facts

| Item | Details |
|:---|:---|
| **Stream** | <code>live/payloads/<wbr>var_256_4095.264</code> — 130 B, sha256 <code>4c2160b919e34894<wbr>e8bae66441d43f1c<wbr>70ea222a1df1ef4a<wbr>d7c9a5c5c98446a8</code> |
| **Standalone PoC** | `poc/svc25.264` — 2,721 B, sha256 <code>d024a689eaf10b64<wbr>4024a0434570143e<wbr>a1ec8e600d65ef79<wbr>4420bd6c43948be5</code> |
| **Linux x64** | `SIGSEGV (SEGV_ACCERR)` in `libjavah264.so+0xd5e10` / `+0xdade8`, exit 134 — 3/3 runs on the untouched jar, re-verified 2026-12-22 |
| **Windows x64** | <code>EXCEPTION_<wbr>ACCESS_<wbr>VIOLATION</code> in `javah264.dll+0x92bc4` (live client) / `destroyDecoder0` `+0x59f10` (standalone `Poc2.close()`) |
| **ASan** | `heap-buffer-overflow` WRITE of size 4 at `decode_slice.cpp:1599`, 1,777 bytes past a 283-byte block (`sMb.pSliceIdc[]`) |
| **Wire limit** | UDP datagram ≤ 2048 B in Netty 4.2.7 → payload ≤ 1,996 B (C2S) / ≤ ~1,960 B (S2C); the 130-byte payload fits with room to spare |

## Contents

| Path | What |
|:---|:---|
| [docs/<wbr>FINDING.md](docs/FINDING.md) | Full technical paper: root cause, PoC byte layout, primitives, live exploit, command execution, impact, remediation |
| [live/<wbr>README.md](live/README.md) | Live in-game PoC: 130-byte payload, attacker/observer mods, server, how to re-run |
| [evidence/<wbr>README.md](evidence/README.md) | Index of every log and what it shows |
| [poc/](poc/) | `svc25.264` + generator (`mkpoc25.py`, `bits.py`) + Java harness `Poc2.java` |
| [live/](live/) | Live testbed: 130-byte payload generator, attacker/observer mods, server config, launch script |
| [evidence/](evidence/) | Crash logs (`hs_err`), ASan report, testbench and live logs, layout table |
| [images/](images/) | Demo GIF/MP4 and static figures |
| [scripts/](scripts/) | Helpers that produced the figures and parse the H.264 payloads; `scripts/rce/` holds the RCE demo recorder, film renderer and chain figure |

## Reproduction

### 1. Standalone, shipped jar, Docker (Linux x64)

The jar ships its own `natives/linux-x64/libjavah264.so`. In an `eclipse-temurin:21-jdk` container with the jar, `Poc2.java` and the two streams:

```bash
javac -cp webcam-fabric-4.4.1-1.21.11.jar Poc2.java

java -cp webcam-fabric-4.4.1-1.21.11.jar:. Poc2 t2.264      # baseline: decode -> 256x64 len=65536, exit 0
java -cp webcam-fabric-4.4.1-1.21.11.jar:. Poc2 svc25.264   # SIGSEGV in libjavah264.so+0xd5e10, exit 134
```

```
#  SIGSEGV (0xb) at pc=0x000077111c3a5e10, pid=55, tid=56
# Problematic frame:
# C  [libjavah264.so+0xd5e10]
```

### 2. Live in-game (attacker client → stock server → victim client)

```
Attacker client (Windows) --UDP 25454--> wc-live-server (Linux, Docker, stock WebcamServer)
                          --UDP 25454--> Victim client (Windows) -> javah264.dll crash
```

Start a stock Fabric 1.21.11 server with `fabric-api` + `webcam-fabric-4.4.1-1.21.11.jar` (see `live/server/`), join two vanilla clients, and on the attacker write the payload path to its `attack.trigger` file (the `wc-atk` helper polls it):

```bash
echo "[REDACTED_PATH]/var_256_4095.264" > <attackerGameDir>/attack.trigger
```

The victim JVM dies within one second; `hs_err_pid*.log` shows `EXCEPTION_ACCESS_VIOLATION` at `javah264.dll+0x92bc4` with the stack `H264Decoder.decodeRGBA0 ← decodeRGBA ← DisplayingVideo.acceptVideoPacket ← … ← WebcamClient.channelRead0`. Full walkthrough: [live/README.md](live/README.md).

### 3. Regenerate the payloads

```bash
cd poc    && python mkpoc25.py                                 # svc25.264      (2,721 B)
cd live   && python mkpoc_live.py payloads/b256x64_base.264 256 4095 var_256_4095.264   # 130 B
```

Both regenerate byte-for-byte (sha256 above).

## Impact

* **Remote kill of every viewer.** The stock server relays one broadcaster's frame to all viewers in `max_display_distance` (default 100 blocks) in the same dimension. One malicious client with `broadcast_permission` (default true) kills every such client — no server access, no crafted server.
* **Memory corruption, not just a crash.** Per-macroblock arrays are written at attacker-chosen indices with partly attacker-controlled values; the extension slice can continue to `first_mb_in_slice` up to 8687 (level limit 543 macroblock rows). On `linux-x64` this faults in `libjavah264.so`; on `windows-x64` it was also observed as silent heap corruption that killed a GC thread later.
* **Control-flow hijack shown live.** An I_PCM macroblock writes 384 attacker bytes at a chosen offset from the picture buffer. With the heap delta `ctx − pData[0]` known (or guessed), a row overwrites `ctx->pGetI16x16LumaPredFunc[6]` with `ucrtbase!system` and the next I16 macroblock calls it with `rcx = pPred`, running an attacker command on the victim (marker file written on the live client, 2026-12-20). Without a leak the delta is random per launch: only 3.4% of fresh decoders are reachable with the luma grid. See [Remote code execution](#remote-code-execution).
* **No user click.** Video arrives automatically once the player joins a server.

## Remote code execution

With the heap layout known, the same write runs an attacker command on the victim. It was shown live twice (2026-12-20 and 2026-12-22) and is a **known-delta** proof: the delta `ctx − pData[0]` was read on the victim by a small observer mod (`wc-spy`).

[![The live RCE run: attacker packets, the victim runs system("cd>rce") and the marker file appears](images/rce-demo.gif)](images/rce-demo.mp4)

<p align="center">
  <a href="images/rce-demo.mp4"><strong>▶ Watch the MP4</strong></a> &nbsp;·&nbsp;
  <a href="images/fig-rce.png">How the call is built</a> &nbsp;·&nbsp;
  <a href="images/rce-marker.png">Still: the marker</a>
</p>

A live run from 2026-12-22 23:26: attacker `VideoC2SPacket` seq 3 = `pair_A.264` (1,266 B), 400 ms later seq 4 = `pair_B.264` (128 B); the observer log shows `R00=cd>rce..` in buffer 1 and the marker file `rce` (56 B) is created in the victim's game directory 0.4 s later; the victim's JVM then dies in `C1 CompilerThread2` (`ntdll.dll+0x1283d`, late heap damage) and the attacker's chat shows `Victim left the game`. The pair was generated for `delta = 717,552` (buffer 1, slot `Chr_6` = `ctx+325792`, `A=203 X=9 R=12 kp=3257 H=204`), read from the victim by `wc-spy`.

![The RCE chain in one picture: one I_PCM row, one call](images/fig-rce.png)

The figure walks the chain on the 2026-12-20 run (`I16_6`, `delta = 1,092,528`, `cd>m1`); the 2026-12-22 run above is the same chain one slot over (`Chr_6`, `ctx+325792`, `slotOff = 0`), `delta = 717,552`, `cd>rce`.

**The chain.** An I_PCM macroblock copies 384 attacker bytes to `pData[0] + 5120·A + 16·X + 320·r`, 16 bytes per row `r`. One 16-byte row overwrites `ctx+325624` — slot 6 of the intra-16×16 luma predictors — with `ucrtbase!system`. The command string (`cd>m1`) goes in row 0 of the I_PCM block at index 0 and again in row 0 of the block at `kp`; the following I16 mode-2 macroblock calls the slot with the decoder's own predicted-pixel pointer as the first argument (`pPred = pData[0]` for the IDR's first macroblock, `pData[0] + 5120·A + 16·X` for the macroblock at `kp`), so whichever call lands first runs `system("cd>m1")`. No address has to be leaked: `system` is boot-stable (`ucrtbase+0xdbae0`, identical bases in 176/176 launches on the test host) and the argument is computed by the decoder. The only unknown is the delta.

**The precondition.** `A`, `X` and `R` are a function of `delta = ctx − pData[0]` of the buffer the crafted frame lands in, and that delta is different on every launch (352 live buffer deltas from 176 fresh decoders, all distinct). In the live proof it was read from the victim's process by the observer mod ([SpyMod.java](evidence/live/SpyMod.java)), which only logs pointers and does not change the layout; the pair was then generated for that delta and sent through the stock relay. Two runs closed it:

* **2026-12-20, slot `I16_6` (`ctx+325624`):** `delta = 1,092,528`, `A=276, X=14, R=15`, `kp=4430`, `H=277`, `cd>m1`. Result: `pair_A.264` (1,284 B) + `pair_B.264` (128 B) → `ctx+325624 = 0x7ff87d32bae0` (and the neighbouring slot 5 zeroed) in the observer log, and the marker file `m1` (56 bytes, the victim's game directory) written by `cd>m1`. The victim's JVM crashed in `C1 CompilerThread1` (03:34:55 against the marker's 03:34:51), after the marker was on disk.
* **2026-12-22 23:26 (the demo above), slot `Chr_6` (`ctx+325792`):** `delta = 717,552`, `A=203, X=9, R=12`, `kp=3257`, `H=204`, `cd>rce` (48th fresh victim of that loop). `pair_A.264` (1,266 B) + `pair_B.264` (128 B) → the observer log shows `R00=cd>rce..` in picture buffer 1 and the marker file `rce` (56 B, same content: the victim's game directory) appears 0.4 s after `pair_A`; the victim JVM dies 0.7 s after the marker in `C1 CompilerThread2` (`ntdll.dll+0x1283d`). Evidence: `evidence/live/rce1222_*`.

For `Chr_6` the pointer lands at `ctx+325792` (`pGetIChromaPredFunc[6]`, offset `0 mod 16`, so `slotOff = 0`); the call still comes from the I16 mode-2 macroblock at `kp`, whose chroma predictor is forced to slot 6 (`Chr_6` is less reliable than `I16_6` in standalone tests, 5/6 vs 9/10 markers, but it covers the deltas `I16_6` cannot).

**The clean variant is possible and was deliberately not pursued.** A delta-independent, no-leak RCE is the same chain with a blind sweep:

* the reachable window is the wall — a luma row only reaches `ctx+325624` for a small positive delta: the window is 2.78 MB wide (`delta` up to ~2.45 MB, `H ≤ 543`); only 7 of 352 live buffers (2.0%) fall inside it, 6 of 176 fresh decoders (3.4%) are planable for slot 6 and ~4.0% for three slots together; inside the window the luma rows cover 80% of the 16-byte grid and the chroma rows add 2.54%;
* a blind sweep was tried: 87 fresh-victim attempts (10 live-planable candidate deltas per victim, with and without the observer) produced 0 markers, and a wrong delta crashes the victim about half the time (12/24 and 27 of 62 in the two blind series);
* one 16-row I_PCM block already carries the pointer in all 16 rows, covering 16 candidate deltas (step 320 B) per frame — verified standalone, but it does not widen the 2.78 MB window;
* the dense `pScaledTCoeff` window (768 B per macroblock, 6.67 MB) puts `ctx+325624` in reach for 15 of 216 live layouts (6.94%), all on the writable AC grid; the write primitive is verified standalone, the end-to-end trigger is not;
* `Chr_6` (`ctx+325792`) and `IdctFour` (`ctx+325808`) cover 3 more in-window deltas that `I16_6` cannot (`1023120, 2154672, 2296736`), and the 2026-12-22 run used `Chr_6` (`delta = 717,552`); the 3-slot union is the same 12 in-window live deltas (2.37% of buffers);
* scans around the picture buffer found no `ctx` pointer at a constant offset from `pData[0]` to aim at instead.

So a clean RCE needs a leak, a delta-independent target, or a long multi-delta sweep with relaunches — the follow-up *live blind marker — delta-independent target / multi-delta sweep* track. It was stopped on purpose once command execution through the stock relay was proven. Full detail, geometry and evidence: [docs/FINDING.md §13](docs/FINDING.md#13-remote-code-execution).

## Remediation

1. **Decoder (root cause).** In `WelsDecodeSlice` / `WelsTargetSliceConstruction`, index `sMb.*` arrays with the AU's allocated geometry (the first NAL's SPS count), not the slice's own `pSps->uiTotalMbCount`; and in `CheckAccessUnitBoundary`, treat a slice whose SPS geometry differs from the active layer's as a new access unit (or reject it). A minimal guard is to require `first_mb_in_slice < AU SPS total MB count`.
2. **Upgrade the bundled native.** `openh264-sys2 0.8.1` vendors OpenH264 at `c2e7c4a3`. The latest `openh264-sys2 0.9.x` vendors OpenH264 `1bca6231` / v2.7.0, which still reproduces this write in our tests (ASan + O2 builds), so a version bump alone does not fix it until the decoder change above lands upstream.
3. **Defence in depth in the mod.** Pre-validate `VideoS2CPacket` NALs (a single-SPS-per-AU check or `first_mb < active SPS MB count`), and raise Netty's UDP receive allocator above 2048 (the default silently truncates larger datagrams — a separate hardening note).

## Credits

Found and exploited by hlop. Field work in the live testbed: 176 freshly launched victim clients, 352 heap layout samples, two known-delta command executions. See [docs/FINDING.md](docs/FINDING.md) for the full evidence chain.
