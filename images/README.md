# Images

| File | What |
|---|---|
| `demo.gif` | annotated live demo of the kill (2026-12-22 run): victim + attacker Minecraft windows, packet relay, crash card, timeline, event log |
| `demo.mp4` | same clip as MP4 (H.264), 6.6 s |
| `demo-poster.png`, `demo-crash.png` | stills: end card and crash card |
| `fig-au.png` | the access-unit layout and the two-geometry root cause |
| `fig-delta.png` | live heap layout: `ctx − pData[0]` for 352 decoder buffers from 176 fresh victim clients |
| `rce-demo.gif` | annotated live demo of the RCE run (2026-12-22 23:26): both Minecraft windows, the two packets, the marker card, the crash card, timeline, event log |
| `rce-demo.mp4` | same clip as MP4 (H.264), 6.6 s |
| `rce-poster.png`, `rce-marker.png` | stills: end card and the marker / crash card |
| `fig-rce.png` | the RCE chain (2026-12-20 run, slot `I16_6`, `cd>m1`): the I_PCM row bytes, the two slots it overwrites, the call, and the known-delta precondition |

The GIF/MP4 are built from real captured frames of both clients (window captures at ~30 fps, annotated).
The demo frames were captured during the 01:07:57 kill (`../evidence/live/hs_err_pid185988.log`).
`scripts/make_figures.py` regenerates the two static figures from `evidence/live/layout_live.tsv`.
The RCE demo frames were captured during the 23:26:40 run (`../evidence/live/rce1222_meta.json`); the GIF/MP4 are annotated renders of those frames (`scripts/rce/film.cjs`), and `fig-rce.png` is rendered by `scripts/rce/fig.cjs`.
