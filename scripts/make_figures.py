"""Regenerate the static figures used in README.md / docs/FINDING.md."""
import os
import json
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, 'images')
os.makedirs(OUT, exist_ok=True)

F = 'C:/Windows/Fonts/'
def font(name, size):
    return ImageFont.truetype(F + name, size)

BG = (11, 15, 22)
PANEL = (17, 23, 33)
STROKE = (40, 52, 72)
TXT = (232, 238, 246)
DIM = (146, 160, 182)
BLUE = (88, 166, 255)
PURPLE = (188, 140, 255)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
AMBER = (242, 184, 75)


def fig_au():
    W, H = 1400, 650
    im = Image.new('RGB', (W, H), BG)
    d = ImageDraw.Draw(im, 'RGBA')
    f_title = font('segoeuib.ttf', 26)
    f_sub = font('segoeui.ttf', 15)
    f_box_t = font('seguisb.ttf', 15)
    f_box_s = font('segoeui.ttf', 13)
    f_mono = font('consola.ttf', 12)
    f_mono_b = font('consolab.ttf', 12)
    f_lab = font('seguisb.ttf', 13)
    f_small = font('segoeui.ttf', 12)

    d.text((24, 16), 'One access unit, two geometries', font=f_title, fill=TXT)
    d.text((24, 50), 'var_256_4095.264  ·  130 bytes  ·  sha256 4c2160b9…46a8', font=f_mono, fill=DIM)

    boxes = [
        # (nal, title, line1, line2, color, bytes)
        ('NAL 7', 'SPS', 'id 0  ·  16×4 MB', '256×64 = 64 MBs', BLUE, '24 B'),
        ('NAL 8', 'PPS', 'pps id 0  →  sps 0', 'entropy: CAVLC', BLUE, '6 B'),
        ('NAL 15', 'SUBSET SPS', 'id 0  ·  16×257 MB', 'profile 83, 4112 MBs', PURPLE, '13 B'),
        ('NAL 5', 'IDR slice', 'pps 0  ·  first_mb 0', 'covers the 64-MB picture', GREEN, '58 B'),
        ('NAL 20', 'SVC ext slice', 'pps 0  ·  first_mb 4095', 'dep 0, no_inter_layer_pred 1', RED, '13 B'),
    ]
    x0 = 24
    y0 = 92
    bw = 256
    gap = 18
    bh = 132
    centers = []
    for i, (nal, title, l1, l2, col, nb) in enumerate(boxes):
        x = x0 + i * (bw + gap)
        rr = (x, y0, x + bw, y0 + bh)
        d.rounded_rectangle(rr, radius=10, fill=PANEL, outline=col, width=2)
        d.text((x + 14, y0 + 10), nal, font=f_mono_b, fill=col)
        d.text((x + bw - 14 - d.textlength(nb, font=f_mono), y0 + 10), nb, font=f_mono, fill=DIM)
        d.text((x + 14, y0 + 34), title, font=f_box_t, fill=TXT)
        d.text((x + 14, y0 + 66), l1, font=f_box_s, fill=(205, 214, 228))
        d.text((x + 14, y0 + 88), l2, font=f_box_s, fill=(205, 214, 228) if i != 2 else AMBER)
        centers.append(x + bw // 2)
        if i < len(boxes) - 1:
            d.line((x + bw - 4, y0 + bh // 2, x + bw + gap + 4, y0 + bh // 2), fill=STROKE, width=2)

    # AU bracket under boxes 3..5
    bx0 = x0 + 3 * (bw + gap)
    bx1 = x0 + 5 * (bw + gap) + bw
    by = y0 + bh + 16
    d.line((bx0 + 4, by, bx1 - 4, by), fill=PURPLE, width=2)
    d.line((bx0 + 4, by, bx0 + 4, by - 8), fill=PURPLE, width=2)
    d.line((bx1 - 4, by, bx1 - 4, by - 8), fill=PURPLE, width=2)
    lab = 'appended to the SAME access unit: same dependency_id, pps_id, frame_num, idr_pic_id, nal_ref_idc'
    d.text((bx0 + 6, by + 8), lab, font=f_small, fill=PURPLE)

    # two columns below: allocation vs walk
    cy = 282
    colw = (W - 48 - 24) // 2
    def card(x, title, col, rows):
        d.rounded_rectangle((x, cy, x + colw, cy + 250), radius=12, fill=PANEL, outline=STROKE, width=1)
        d.rounded_rectangle((x, cy, x + colw, cy + 38), radius=12, fill=(24, 32, 46), outline=STROKE, width=1)
        d.text((x + 16, cy + 10), title, font=f_lab, fill=col)
        y = cy + 56
        for kind, text in rows:
            if kind == 'h':
                d.text((x + 16, y), text, font=f_box_s, fill=(205, 214, 228))
            elif kind == 'm':
                d.text((x + 16, y), text, font=f_mono, fill=(205, 214, 228))
            elif kind == 'hl':
                d.text((x + 16, y), text, font=f_mono_b, fill=AMBER)
            y += 25

    card(24, 'ALLOCATION  —  geometry of the FIRST NAL of the AU', BLUE, [
        ('h', 'WelsDecodeInitAccessUnitStart: ctx->pSps = slice of uiStartPos (the IDR)'),
        ('h', 'InitConstructAccessUnit → AllocPicBuffOnNewSeqBegin → SyncPictureResolutionExt'),
        ('m', 'pCtx->pSps  = SPS 0: 16×4 MB (256×64)   →   64 macroblocks'),
        ('m', 'sMb.pSliceIdc[]        64 × 4 B   = 256 B  (283-B block, ASan)'),
        ('m', 'sMb.pNzc[]             64 × 24 B  = 1536 B'),
        ('m', 'sMb.pIntra4x4FinalMode 64 × 16 B  = 1024 B'),
        ('hl', 'arrays sized for 64 MBs'),
    ])

    card(24 + colw + 24, 'DECODE WALK  —  geometry of the NAL being decoded', RED, [
        ('h', 'ParseSliceHeader: extension flag → pSps = sSubsetSpsBuffer[pps->iSpsId]'),
        ('h', 'WelsDecodeSlice: kiCountNumMb = pSliceHeader->pSps->uiTotalMbCount'),
        ('m', 'subset SPS 0: 16×257 MB (256×4112)  →   kiCountNumMb = 4112'),
        ('m', 'first_mb_in_slice = 4095, iMbXy = 4095  →  every per-MB write'),
        ('m', 'pCurDqLayer->pSliceIdc[4095] = 4095<<7'),
        ('m', 'ST32(&pNzc[4095][0..20], 0)   ← live crash: javah264.dll+0x92bc4'),
        ('hl', 'MB indices 64 … 4095 are out of bounds'),
    ])

    # bottom line
    yb = 558
    d.rounded_rectangle((24, yb, W - 24, yb + 66), radius=10, fill=(22, 28, 40), outline=STROKE)
    d.text((40, yb + 10), 'Why the width gate does not reject it:', font=f_lab, fill=AMBER)
    d.text((40, yb + 34), 'WelsTargetSliceConstruction rejects only when the layer width differs (ERR_INFO_WIDTH_MISMATCH).  '
           'Both SPS are 16 MB wide; only the height differs → the gate passes.', font=f_box_s, fill=(205, 214, 228))

    im.save(os.path.join(OUT, 'fig-au.png'))
    return im


def fig_delta():
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np

    path = os.path.join(ROOT, 'evidence', 'live', 'layout_live.tsv')
    if not os.path.exists(path):
        return None
    rows = [l.split('\t') for l in open(path, encoding='utf-8', errors='ignore').read().splitlines()[1:] if l.strip()]
    hdr = open(path, encoding='utf-8', errors='ignore').read().splitlines()[0].split('\t')
    i0, i1 = hdr.index('delta_buf0'), hdr.index('delta_buf1')
    ds = []
    for r in rows:
        ds += [int(r[i0]), int(r[i1])]
    ds = sorted(set(ds))
    win = 543 * 5120 - 325624
    hit = [d for d in ds if 0 <= d < win]

    fig, ax = plt.subplots(figsize=(11, 3.6), dpi=160)
    fig.patch.set_facecolor('#0b0f16')
    ax.set_facecolor('#0e1420')
    xs = np.arange(len(ds))
    vals = np.array(ds, dtype=float)
    ax.scatter(xs, vals, s=7, c='#586a86', zorder=2, linewidths=0)
    hx = [i for i, d in enumerate(ds) if 0 <= d < win]
    ax.scatter(hx, [ds[i] for i in hx], s=28, c='#3fb950', zorder=3, edgecolors='#0b0f16', linewidths=0.6)
    ax.axhspan(0, win, color='#3fb950', alpha=0.10, zorder=1)
    ax.axhline(0, color=(0.55, 0.62, 0.74), lw=0.8)
    ax.set_yscale('symlog', linthresh=1e6)
    ax.set_ylim(-4e9, 5e9)
    ax.set_xlim(-5, len(ds) + 5)
    ax.set_xlabel('buffer index (sorted; 352 buffers from 176 fresh victim clients)', color='#9aa9bd', fontsize=9)
    ax.set_ylabel('ctx − pData[0]  (bytes)', color='#9aa9bd', fontsize=9)
    ax.tick_params(colors='#9aa9bd', labelsize=8)
    for s in ax.spines.values():
        s.set_color('#2a364a')
    ax.grid(True, color='#1a2434', lw=0.6)
    ax.annotate('plan window  [0, 2.45 M)  —  7 of 352 buffers (2.0%)\n'
                'on the I_PCM luma grid for ctx+325624:  6 / 176 decoders (3.4%)',
                xy=(hx[len(hx) // 2], 6e5), xytext=(len(ds) * 0.30, 4e8),
                color='#d9e1ec', fontsize=9,
                arrowprops=dict(arrowstyle='->', color='#3fb950', lw=1.2))
    ax.set_title('Live heap layout: ctx − pData[0] per decoder buffer (webcam-fabric 4.4.1, 352 samples)',
                 color='#e8eef6', fontsize=12, loc='left', pad=12)
    fig.tight_layout()
    fig.savefig(os.path.join(OUT, 'fig-delta.png'), facecolor=fig.get_facecolor())
    plt.close(fig)
    return len(ds), len(hit)


if __name__ == '__main__':
    fig_au()
    r = fig_delta()
    print('figures written to', OUT, r)
