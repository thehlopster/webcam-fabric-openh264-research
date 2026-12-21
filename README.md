# ![webcam-fabric 4.4.1 — remote heap out-of-bounds write in the bundled H.264 decoder](images/cover.svg "Research note / paper — 22 December 2026 — hlop")

<p align="center">
  <a href="docs/FINDING.md"><strong>Full paper</strong></a> &nbsp;·&nbsp;
  <a href="#abstract">Abstract</a> &nbsp;·&nbsp;
  <a href="#summary">Summary</a> &nbsp;·&nbsp;
  <a href="#impact">Impact</a> &nbsp;·&nbsp;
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
| [docs/<wbr>FINDING.md](docs/FINDING.md) | Full technical paper: root cause, PoC byte layout, primitives, live exploit, impact, remediation |
| [live/<wbr>README.md](live/README.md) | Live in-game PoC: 130-byte payload, attacker/observer mods, server, how to re-run |
| [evidence/<wbr>README.md](evidence/README.md) | Index of every log and what it shows |
| [poc/](poc/) | `svc25.264` + generator (`mkpoc25.py`, `bits.py`) + Java harness `Poc2.java` |
| [live/](live/) | Live testbed: 130-byte payload generator, attacker/observer mods, server config, launch script |
| [evidence/](evidence/) | Crash logs (`hs_err`), ASan report, testbench and live logs, layout table |
| [images/](images/) | Demo GIF/MP4 and static figures |
| [scripts/](scripts/) | Helpers that produced the figures and parse the H.264 payloads |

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
* **Control-flow hijack shown live.** An I_PCM macroblock writes 384 attacker bytes at a chosen offset from the picture buffer. With the heap delta `ctx − pData[0]` known (or guessed), a row overwrites `ctx->pGetI16x16LumaPredFunc[6]` with `ucrtbase!system` and the next I16 macroblock calls it with `rcx = pPred`, running an attacker command on the victim (marker file written on the live client, 2026-12-21). Without a leak the delta is random per launch: only 3.4% of fresh decoders are reachable with the luma grid.
* **No user click.** Video arrives automatically once the player joins a server.

## Remediation

1. **Decoder (root cause).** In `WelsDecodeSlice` / `WelsTargetSliceConstruction`, index `sMb.*` arrays with the AU's allocated geometry (the first NAL's SPS count), not the slice's own `pSps->uiTotalMbCount`; and in `CheckAccessUnitBoundary`, treat a slice whose SPS geometry differs from the active layer's as a new access unit (or reject it). A minimal guard is to require `first_mb_in_slice < AU SPS total MB count`.
2. **Upgrade the bundled native.** `openh264-sys2 0.8.1` vendors OpenH264 at `c2e7c4a3`. The latest `openh264-sys2 0.9.x` vendors OpenH264 `1bca6231` / v2.7.0, which still reproduces this write in our tests (ASan + O2 builds), so a version bump alone does not fix it until the decoder change above lands upstream.
3. **Defence in depth in the mod.** Pre-validate `VideoS2CPacket` NALs (a single-SPS-per-AU check or `first_mb < active SPS MB count`), and raise Netty's UDP receive allocator above 2048 (the default silently truncates larger datagrams — a separate hardening note).

## Credits

Found and exploited by hlop. Field work in the live testbed: 176 freshly launched victim clients, 352 heap layout samples, two known-delta command executions. See [docs/FINDING.md](docs/FINDING.md) for the full evidence chain.
