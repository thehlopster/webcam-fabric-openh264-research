const fs = require('fs')
const { chromium } = (() => { try { return require('playwright-core') } catch (e) { return require('[REDACTED_PATH]/playwright-core') } })()
const OUT = process.argv[2] || __dirname + '/'
const common = `<!doctype html><meta charset="utf-8"><style>
*{box-sizing:border-box}
:root{--blue:#90c5ff;--accent:#ff907b;--dim:#aec2dc;--line:#304056;--green:#74e2cd;--red:#ff927e;--amber:#ffca82;--purple:#bda3fd}
body{margin:0;font:18px/1.35 "Segoe UI";color:#edf4ff;background:#0b1320;}
main{padding:32px 36px;width:1200px;background:linear-gradient(144deg,#101f34 0%,#0b1320 43%)}
header,.row{display:flex;justify-content:space-between;align-items:center}
header{margin-bottom:22px}
h1{margin:0;font-size:37px;letter-spacing:-1px;line-height:1.2}
header div{font:18px Consolas;color:var(--dim);text-align:right}
header div span{display:block;margin-bottom:6px;color:#f0f5ff}
h1 .muted{color:#94bfff}
.label{color:var(--blue);font:bold 17px Consolas;letter-spacing:1.8px}
.label:before{display:inline-block;content:"";background:repeating-linear-gradient(90deg,var(--accent) 0 6px,transparent 6px 10px);width:26px;height:14px;margin-right:14px}
main>.label{margin-bottom:10px}
.steps{display:grid;grid-template-columns:1.16fr .9fr 1fr;gap:3px;margin-top:4px}
.step{background:#16253a;padding:16px 15px 17px;border-top:4px solid var(--ink);font:17px/1.46 "Segoe UI";color:#cfddf0;min-width:0}
.step .row{color:var(--ink);font:bold 18px Consolas}
.step .row small{color:#bdd0e6;font:16px Consolas}
.step strong{font-size:21px;display:block;margin:10px 0 8px;color:#fff}
.step code{font:16.5px/1.42 Consolas;color:#e3ecf9;display:block;white-space:pre-wrap;overflow-wrap:anywhere}
.step code b{color:var(--ink);font-weight:normal}
.slot{display:flex;justify-content:space-between;gap:10px;font:16.5px/1.5 Consolas;color:#cbd9ec;padding:1px 0}
.slot i{color:#8fa6c4;font-style:normal}
.slot b{font-weight:normal;color:#e9f2ff}
.slot.hit b{color:var(--green)}
.slot.zero b{color:#8fa6c4}
.arrow{display:grid;grid-template-columns:1.16fr .9fr 1fr;gap:3px;margin:0}
.arrow div{display:flex;align-items:center;justify-content:center;height:30px;color:var(--dim);font:16px Consolas;gap:10px}
.arrow div:after{content:"→";font-size:22px;color:var(--green)}
.arrow div:last-child:after{content:""}
.bytes{display:grid;grid-template-columns:repeat(16,1fr);gap:2px;margin:10px 0 6px}
.bytes b{font:14px Consolas;text-align:center;background:#0f1c2d;color:#9fb4d1;padding:4px 0;border-radius:2px;font-weight:normal}
.bytes b.c{background:#1d3a33;color:var(--green)}
.bytes b.p{background:#2a2440;color:var(--purple)}
.legend{display:flex;gap:14px;font:14px Consolas;color:var(--dim);margin-bottom:4px;white-space:nowrap}
.legend span:before{content:"";display:inline-block;width:8px;height:8px;margin-right:6px;border-radius:2px;background:var(--c)}
.note{display:flex;gap:26px;align-items:center;border-left:4px solid #ffca82;padding:0 0 0 18px;margin-top:22px;font-size:18px;color:#cbdcee}
.note b{min-width:196px;font-size:19px;color:#ffcf93;line-height:1.26}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:0;padding-top:18px;border-top:1px solid var(--line);margin-top:20px}
.stat{padding:0 20px;font:17px/1.45 "Segoe UI";color:#c9d9ee;border-left:1px solid var(--line)}
.stat:first-child{padding-left:0;border-left:none}
.stat b{display:block;font-size:30px;letter-spacing:-.6px;line-height:1.1;margin-bottom:4px}
.stat.g b{color:var(--green)} .stat.b b{color:var(--blue)} .stat.r b{color:var(--red)} .stat.a b{color:var(--amber)}
footer{margin-top:22px;padding-top:17px;border-top:1px solid var(--line);color:var(--dim);font:16px Consolas;display:flex;justify-content:space-between}
</style>`

const doc = common + `<main>
<div class="label">FIG. 03 &nbsp; / &nbsp; OPENH264</div>
<header><h1>One row, <span class="muted">one call</span>: <span style="color:#ff927e">cd&gt;m1</span> on the victim</h1><div><span>pair_A.264 1,284 B &nbsp;+&nbsp; pair_B.264 128 B</span>live, 20 Dec 2026 &nbsp;·&nbsp; known delta 1,092,528</div></header>

<div class="arrow"><div>I_PCM @ kp=4430 lands in ctx</div><div>slot 6 becomes system</div><div>I16 trigger calls it</div></div>
<div class="steps">
 <div class="step" style="--ink:var(--green)"><div class="row">1 &nbsp;WRITE <small>I_PCM @ kp = 4430</small></div>
  <strong>row 15 of the block</strong>
  <code>pData[0] + 5120·A + 16·X + 320·r
A=276  X=14  R=15  slotOff=8
H=277,  kp = 16A + X = 4430
pPred = pData[0] + 1,413,344
row 15 = pPred + 4,800 = ctx+325616</code>
  <div class="bytes"><b class="c">63</b><b class="c">64</b><b class="c">3e</b><b class="c">6d</b><b class="c">31</b><b class="c">00</b><b class="c">00</b><b class="c">00</b><b class="p">e0</b><b class="p">ba</b><b class="p">32</b><b class="p">7d</b><b class="p">f8</b><b class="p">7f</b><b class="p">00</b><b class="p">00</b></div>
  <div class="legend"><span style="--c:#74e2cd">"cd&gt;m1" + NUL, 8 B</span><span style="--c:#bda3fd">system 0x7ff87d32bae0, 8 B</span></div>
 </div>
 <div class="step" style="--ink:var(--purple)"><div class="row">2 &nbsp;HIJACK <small>ctx+325616</small></div>
  <strong>two slots, one row</strong>
  <div class="slot"><span><i>ctx+325616</i> I16[5]</span><b>7ff821503040</b></div>
  <div class="slot hit"><span><i>ctx+325624</i> I16[6]</span><b>7ff87d32bae0</b></div>
  <div class="slot"><span><i>ctx+325632</i> I4x4[0]</span><b>7ff821562e90</b></div>
  <code style="margin-top:10px">slot 5 = 0 &nbsp; slot 6 = system
was javah264+0x23040 / +0x23110
ucrtbase base 7ff87d250000
+ 0xdbae0 = 0x7ff87d32bae0</code>
 </div>
 <div class="step" style="--ink:var(--red)"><div class="row">3 &nbsp;CALL <small>B: I16 mode 2</small></div>
  <strong>system("cd&gt;m1")</strong>
  <code>pair_B: prefix + IDR + I16@kp
the IDR's first MB calls
  slot6(rcx = pData[0])  → row 0
the MB at (A,X) calls
  slot6(rcx = pPred)      → row 15
rcx is decoder-computed,
no heap address is known</code>
 </div>
</div>

<div class="note"><b>Why the delta<br>is a precondition</b><div>A, X and R follow from <b style="color:#ffcf93">delta = ctx − pData[0]</b>, and that delta is a fresh value on every launch (352 live buffers, all distinct). The live proof read it on the victim with the observer mod <b style="color:#ffcf93">wc-spy</b> (read-only) — so this is a known-delta execution. Blind, no-leak attempts hit the 2.78 MB window for 3.4% of fresh decoders.</div></div>

<section class="stats">
 <div class="stat g"><b>m1 · 56 B</b>marker written on the victim<br><span style="color:#8fa6c4">C:\\…\\client-victim\\</span></div>
 <div class="stat b"><b>delta 1,092,528</b>buffer 1, read by wc-spy<br><span style="color:#8fa6c4">13th fresh victim, 03:34:47</span></div>
 <div class="stat a"><b>+0.4 s</b>pair_A decoded → m1 on disk<br><span style="color:#8fa6c4">03:34:48.17 → 03:34:48.58</span></div>
 <div class="stat r"><b>03:34:55</b>late JVM crash, 6 s later<br><span style="color:#8fa6c4">hs_err: C1 CompilerThread1</span></div>
</section>
<footer><span>webcam-fabric 4.4.1 &nbsp;/&nbsp; OpenH264 0.8.1 &nbsp;/&nbsp; Windows x64</span><span>evidence/live/ &nbsp;·&nbsp; run.log, pair_A.264, pair_B.264, spy_after_13.log, m1</span></footer>
</main>`

;(async () => {
  const browser = await chromium.launch({ args: ['--disable-lcd-text'], executablePath: process.env.LOCALAPPDATA + '/ms-playwright/chromium-1208/chrome-win64/chrome.exe' })
  const page = await browser.newPage({ viewport: { width: 1200, height: 1200 }, deviceScaleFactor: 2 })
  await page.setContent(doc)
  const bad = await page.evaluate(() => [...document.querySelectorAll('main *')].filter(e => e.clientWidth > 0 && e.scrollWidth > e.clientWidth + 1).map(e => e.className))
  console.log('overflow', bad)
  await page.locator('main').screenshot({ path: OUT + 'fig-rce.png' })
  await page.setViewportSize({ width: 1200, height: 1200 })
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
