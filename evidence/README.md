# Evidence index

All logs are the raw output of the runs described in [../docs/FINDING.md](../docs/FINDING.md) and [../live/README.md](../live/README.md). Paths in log headers point at the machines that produced them.

## standalone/ — shipped jar in a standalone JVM

| File | What it shows |
|---|---|
| `run1.log`, `run2.log`, `run3.log` | Docker `wcprobe:java`, untouched `orig.jar` (sha256 `658504…6087`), `Poc2 svc25.264` → `SIGSEGV (SEGV_ACCERR)` in `libjavah264.so+0xd5e10` (run1) / `+0xdade8` (run2, run3), `EXIT=134`, 3/3 |
| `rerun-2026-12-22.log` | fresh re-run on `eclipse-temurin:21-jdk`: baseline `t2.264` → `256x64 len=65536`, exit 0; `svc25.264` → `SIGSEGV` at `libjavah264.so+0xd5e10`, exit 134 |
| `asan_shipped.log` | ASan-instrumented OpenH264 (`openh264-sys2 0.8.1`, jar settings `uiTargetDqLayer=0`, `EC=0`, 0 threads): `heap-buffer-overflow WRITE of size 4` at `decode_slice.cpp:1599` (`WelsDecodeSlice`), 1,777 bytes after the 283-byte `sMb.pSliceIdc[]` block allocated in `InitialDqLayersContext` (`decoder_core.cpp:1579`) |
| `windows_run_stdout.log`, `hs_err_windows_pid87948.log` | Windows standalone `Poc2 svc25.264`: `decodeRGBA` returns `null` twice, then `EXCEPTION_ACCESS_VIOLATION` in `javah264.dll+0x59f10` (`destroyDecoder0`) while freeing the corrupted heap |

## live/ — Minecraft 1.21.11 clients, stock server, in-game

| File | What it shows |
|---|---|
| `hs_err_pid185988.log` | **2026-12-22 01:07:57** live kill with the 130-byte payload: `EXCEPTION_ACCESS_VIOLATION (0xc0000005) at pc=0x00007ff821572bc4` (`javah264.dll+0x92bc4`, `movq %r13,(%rbp)` zeroing `pNzc[4095]`), `siginfo: writing address 0x22af4c73078`, thread `"Webcam Client #0"`, stack `H264Decoder.decodeRGBA0 ← decodeRGBA ← DisplayingVideo.acceptVideoPacket ← VideoPacketBuffer.receivePacket ← … ← DecryptDecodeInboundS2CHandler.channelRead0` |
| `spy-185988.log` | observer-mod (`wc-spy`) layout lines of that same victim: `ctx=22b158489d0`, `pd0=22af11bdca0`, `iMbH=257`, `slot6=7ff821503110` (untouched), `javah264=7ff8214e0000` |
| `attacker_client.out.log` | attacker log: `01:07:57 [WC-ATK] sending seq=1 len=130 path=…/var_256_4095.264 … via /[REDACTED_IP]` / `sent seq=1 len=130`, `01:07:58 Victim left the game` |
| `server_docker.log` | server container log: `22:08:03 Victim joined the game` / `Successfully authenticated Victim`, `22:08:25 Victim lost connection: Disconnected` (container time is UTC = host UTC+3) |
| `hs_err_pid102012.log` | 2026-12-22 01:06:10 kill where the corruption surfaced later in the JVM `VMThread`: `EXCEPTION_ACCESS_VIOLATION reading address 0xffffffffffffffff`, `RAX=0x8080808080808080` with the victim already disconnected by the same 130-byte payload |
| `victim_hs_err_pid97660.log` | 2026-12-18 03:15:14 kill: `EXCEPTION_ACCESS_VIOLATION at pc=0x00007ff810d40d2d` in native `javah264` code, same `"Webcam Client #0"` stack |
| `victim_hs_err_pid180324_gc_crash.log`, `victim_hs_err_pid181576_gc_crash.log` | earlier kills with the 128-byte `svcsmall.264` variant; heap corruption surfaced in GC threads |
| `victim_client.out.log`, `server_latest.log`, `victim.out.log` | the 2026-12-18 client/server logs (hs_err path, `Victim left the game`, attacker staying connected) |
| `layout_live.tsv`, `analyze_live.out` | 176 freshly launched live decoders: per-buffer `ctx − pData[0]` deltas (352 values, all distinct), planability flags, module bases (1 tuple across 176 runs) |
| `run.log`, `pair_A.264`, `pair_B.264`, `spy_base_13.log`, `spy_after_13.log`, `m1`, `SUCCESS.txt`, `q_tmp.txt`, `hs_err_pid141464.log` | **2026-12-21 known-delta command execution** (`proofD` attempt 13, delta 1,092,528): attacker queue, the two payloads (1,284 B + 128 B), observer before/after (`slot6=7ff87d32bae0`, `iMbH=277`, `R00=cd>m1`), the 56-byte marker file written on the victim, and the late compiler-thread crash after the marker was on disk |
| `AtkMod.java`, `SpyMod.java` | sources of the attacker queue mod (`wc-atk`, also `../live/mods/src/wc/atk/`) and observer mod (`wc-spy`, also `../live/mods/src/wc/spy/`) |

## Rebuild the figures

```
python scripts/make_figures.py     # images/fig-au.png, images/fig-delta.png
```
