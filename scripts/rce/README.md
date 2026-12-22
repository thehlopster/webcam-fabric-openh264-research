# RCE demo pipeline

The three scripts behind `images/rce-demo.gif`, `images/rce-demo.mp4` and `images/fig-rce.png`.

| Script | What it does |
|---|---|
| `demo_run.py <out> [cmd] [max_attempts]` | Live loop: launches a fresh victim per attempt, reads `ctx − pData[0]` from the observer mod `wc-spy`, picks a planable slot (`live/gen4.py choose`), builds the pair (`live/gen4.py build`), records both Minecraft windows at 15 fps while the attacker sends `pair_A.264` + 400 ms + `pair_B.264` via `wc-atk`, and writes `meta.json`, `spy_after.log`, `marker.bin`, `hs_err.log`, `SUCCESS.txt` into `<out>`. Needs the live testbed of `live/README.md` running (paths at the top of the file). |
| `film.cjs <run_dir>` | Renders the annotated film HTML from `<run_dir>/meta.json` (`frames/v/v_*.png`, `frames/a/a_*.png` — the cropped 520×308 window frames) into `<run_dir>/out/f_00.png … f_78.png`; ffmpeg turns those into the GIF and the MP4. |
| `fig.cjs <out_dir>` | Renders `fig-rce.png` (the chain figure, 1200 px wide, 2× scale). |

The run directory of the recorded clip is `[REDACTED_PATH]/rce_run` (raw 870×519 / 880×550 window captures in `frames/v_*.png`, `a_*.png` + `meta.json`); the build directory `[REDACTED_PATH]/rce_build` holds the client-area crops scaled to 520×308 in `frames/v/v_*.png`, `frames/a/a_*.png`, a copy of `meta.json`, the rendered frames in `out/f_00.png … f_78.png` and the encoded GIF/MP4.
