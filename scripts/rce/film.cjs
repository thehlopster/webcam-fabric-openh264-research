const fs = require('fs'), { pathToFileURL } = require('url')
const DIR = process.argv[2] || __dirname
const { chromium } = (() => { try { return require('playwright-core') } catch (e) { return require('[REDACTED_PATH]/playwright-core') } })()
fs.mkdirSync(DIR + '/out', { recursive: true })
const META = JSON.parse(fs.readFileSync(DIR + '/meta.json', 'utf8'))
const VT = META.frames.filter(f => f['v']).map(f => f.t)
const AT = META.frames.map(f => f.t)

const html = `<!doctype html><meta charset=utf-8><style>
*{box-sizing:border-box}
body{background:#0b1320;color:#f3f7ff;font:20px 'Segoe UI';margin:0;padding:0 24px}
.relay,footer,.screens,.heads{display:flex;align-items:center;justify-content:space-between}
.heads div{width:520px;display:flex;align-items:center;gap:12px;height:56px}
.heads b{font-size:22px;letter-spacing:.2px}
.heads i{height:12px;width:12px;background:#6ae1bb}
.heads div+div i{background:#79b5ff}
.heads span{margin-left:auto;font:16px 'Segoe UI';color:#a8bfd9}
.screens{gap:16px}
.screen{position:relative;width:520px;height:308px;overflow:hidden;border-radius:5px;background:#0b1320;flex:none}
.screen img{position:absolute;left:0;top:0;width:520px;height:308px;display:block}
.tag{display:none;position:absolute;width:214px;font:bold 17px/22px Consolas;color:#c0dbff;background:#102740;text-align:center;padding:7px 0;top:66px;border-left:4px solid #80b9ff}
.tag small{display:block;font:15px/21px 'Segoe UI'}
#incoming{right:0;top:150px;color:#d8c2ff;background:#221e3e;border-left:none;border-right:4px solid #bd98ff}
#marker{display:none;position:absolute;left:0;right:0;bottom:0;height:74px;background:#0d2a24;border-top:4px solid #58d8b4;padding:9px 16px;color:#c9f6e9;font:17px/23px 'Segoe UI'}
#marker b{display:block;font:bold 21px 'Segoe UI';color:#7bf0cd}
#marker code{font:16px Consolas;color:#e3fff6}
#fail{display:none;position:absolute;inset:0;background:#191721;border-top:4px solid #ff806c;padding:20px 22px;font:17px/27px Consolas}
#fail b{color:#ff9682;display:block;font:bold 27px 'Segoe UI';margin-bottom:2px}
#fail section{margin-top:13px;border-top:1px solid #46313c;padding-top:11px}
#fail span{display:inline-block;width:150px;font:17px 'Segoe UI';color:#c2b8c6}
.relay{height:72px;gap:20px;font:17px Consolas;color:#bad1ee}
.relay section{flex:1;text-align:center}
.relay section b{font:600 19px/24px 'Segoe UI';color:#e7effa;display:block}
.relay section small{font:15px Consolas;color:#a2b7d5;display:block}
.line{display:flex;gap:12px;align-items:center;width:343px;justify-content:center}
.line i{height:2px;flex:1;background:currentColor;position:relative}
.line i:first-child:before{content:"";position:absolute;left:0;top:-5px;width:10px;height:10px;border-left:2px solid;border-bottom:2px solid;transform:rotate(45deg)}
#rail{width:100%;height:4px;background:#293850;position:relative;margin-top:2px}
#bar{height:100%;background:#85bfff}
#rail i{position:absolute;top:-4px;width:12px;height:12px;background:#293850;transform:translateX(-50%)}
#rail i:nth-of-type(1){background:#85bfff}
#rail i:nth-of-type(2){background:#bda3fd}
#rail i:nth-of-type(3){background:#58d8b4}
#rail i:nth-of-type(4){background:#ff806c}
#rail i:nth-of-type(5){background:#ffca82}
#log{margin-top:12px}
.row{display:flex;gap:15px;height:29px;align-items:center;padding:0 12px;font:18px 'Segoe UI';border-radius:4px;white-space:nowrap}
.row span{font:16px Consolas;color:#afc2da}
.row i{width:9px;height:9px;background:var(--fg);flex:none}
footer{height:44px;border-top:1px solid #233249;margin-top:8px;color:#a4bddb;font:16px Consolas}
footer b{font-weight:normal;color:#e0edfd}
</style>
<div class="heads"><div><i id="status"></i><b>Victim</b><span id="state">Minecraft 1.21.11 · webcam-fabric 4.4.1 · wc-spy</span></div><div><i></i><b>Attacker</b><span>Minecraft 1.21.11 · webcam-fabric 4.4.1 + wc-atk</span></div></div>
<div class="screens"><div class="screen"><img id="vim"><div id="incoming" class="tag">VideoS2CPacket<small>pair_A · 1,266 B</small></div>
<div id="marker"><b>command ran: system("cd&gt;rce")</b><code>marker file <u>rce</u> · 56 B · victim game dir</code></div>
<div id="fail"><b>Victim JVM killed</b>C1 CompilerThread2 · ntdll.dll+0x1283d
<section><span>ran</span>system("cd&gt;rce")<br><span>marker rce</span>56 B, on disk 23:26:40<br><span>slot</span>Chr_6 · ctx+325792<br><span>plan</span>A=203  X=9  R=12  kp=3257  H=204</section></div></div>
<div class="screen"><img id="aim"><div id="outgoing" class="tag">VideoC2SPacket<small>pair_A · 1,266 B</small></div></div></div>
<div class="relay"><div class="line" id="s2c"><i></i>VideoS2CPacket<i></i></div><section><b>WebcamServer</b><small>Linux · Docker · 1.21.11 · stock relay</small></section><div class="line" id="c2s"><i></i>VideoC2SPacket<i></i></div></div>
<div id="rail"><div id="bar"></div><i id="s1"></i><i id="s2"></i><i id="s3"></i><i id="s4"></i><i id="s5"></i></div>
<div id="log"></div><footer><b>webcam-fabric 4.4.1 &nbsp; / &nbsp; OpenH264 &nbsp; / &nbsp; known delta 717,552</b><span>22 DEC 2026 &nbsp; · &nbsp; <b id="time"></b> / 6.58 s</span></footer>`
fs.writeFileSync(DIR + '/film.html', html)

;(async () => {
  const browser = await chromium.launch({ args: ['--disable-lcd-text'], executablePath: process.env.LOCALAPPDATA + '/ms-playwright/chromium-1208/chrome-win64/chrome.exe' })
  const page = await browser.newPage({ viewport: { width: 1108, height: 716 }, deviceScaleFactor: 2 })
  await page.goto(pathToFileURL(DIR + '/film.html').href)
  await page.evaluate(({ vt, at }) => {
    const SEGS = [[0, 1.1, 0, 1.1], [1.1, 2.0, 1.1, 1.9], [2.0, 3.4, 1.9, 2.6], [3.4, 4.6, 2.6, 3.6], [4.6, 6.58, 3.6, 4.3]]
    const toCap = tv => { for (const [v0, v1, c0, c1] of SEGS) if (tv <= v1) return c0 + (tv - v0) / (v1 - v0) * (c1 - c0); return SEGS[SEGS.length - 1][3] }
    const inv = tc => { for (const [v0, v1, c0, c1] of SEGS) if (tc <= c1) return v0 + (tc - c0) / (c1 - c0) * (v1 - v0); return SEGS[SEGS.length - 1][1] }
    const CAP = { A: 1.40, B: 1.83, M: 1.91, DEAD: 2.61, CHAT: 3.58 }
    const T = { A: inv(CAP.A), B: inv(CAP.B), M: inv(CAP.M), DEAD: inv(CAP.DEAD), CHAT: inv(CAP.CHAT) }
    const idxOf = (arr, tc) => { let k = 0; for (let i = 0; i < arr.length; i++) if (arr[i] <= tc) k = i; return k }
    const rows = [
      [0.0, '37', '#6ae1bb', 'Victim and attacker in-game on stock 1.21.11 server, webcam-fabric 4.4.1'],
      [T.A, '39', '#85bfff', 'Attacker sends pair_A.264 — seq=3, 1,266 B: I_PCM rows → ctx+325792'],
      [T.B, '40', '#bda3fd', 'Attacker sends pair_B.264 — seq=4, 128 B: I16 mode 2 @ kp=3257 calls slot 6'],
      [T.M, '40', '#58d8b4', 'Victim runs system("cd>rce") → marker file rce, 56 B, in the game directory'],
      [T.DEAD, '40', '#ff806c', 'Victim JVM dies in C1 CompilerThread2 (ntdll.dll+0x1283d) — late JVM heap damage, after the marker'],
      [T.CHAT, '41', '#ffca82', 'Attacker chat: “Victim left the game” — the victim process is gone']
    ]
    const marks = [T.A, T.B, T.M, T.DEAD, T.CHAT]
    marks.forEach((t, i) => { document.getElementById('s' + (i + 1)).style.left = (t / 6.58 * 100) + '%' })
    const get = id => document.getElementById(id)
    window.frame = async n => {
      const tv = n / 12
      const tc = toCap(tv)
      const vi = idxOf(vt, tc), ai = idxOf(at, tc)
      get('vim').src = 'frames/v/v_' + String(vi).padStart(4, '0') + '.png'
      get('aim').src = 'frames/a/a_' + String(ai).padStart(4, '0') + '.png'
      const dead = tv >= T.DEAD - 0.02
      get('outgoing').style.display = (tv >= T.A && tv < T.B + 0.35) ? 'block' : 'none'
      get('outgoing').innerHTML = tv < T.B ? 'VideoC2SPacket<small>pair_A · 1,266 B</small>' : 'VideoC2SPacket<small>pair_B · 128 B</small>'
      get('incoming').style.display = (tv >= T.A + 0.22 && tv < T.DEAD) ? 'block' : 'none'
      get('incoming').innerHTML = tv < T.B + 0.05 ? 'VideoS2CPacket<small>pair_A · 1,266 B</small>' : 'VideoS2CPacket<small>pair_B · 128 B</small>'
      get('marker').style.display = (tv >= T.M && tv < T.DEAD) ? 'block' : 'none'
      get('fail').style.display = dead ? 'block' : 'none'
      get('status').style.background = dead ? '#ff806c' : ''
      get('state').textContent = dead ? 'Process dead' : 'Minecraft 1.21.11 · webcam-fabric 4.4.1 · wc-spy'
      get('state').style.color = dead ? '#ff9682' : ''
      get('c2s').style.color = (tv >= T.A && tv < T.B + 0.35) ? '#85bfff' : '#95acc9'
      get('s2c').style.color = (tv >= T.A + 0.22 && tv < T.DEAD) ? '#bda3fd' : '#95acc9'
      get('log').innerHTML = rows.map(([start, t, c, s], i) => '<div class="row" style="--fg:' + c + ';background:' + (tv >= start && tv < (rows[i + 1]?.[0] ?? 99) ? c + '18' : (tv < start ? 'transparent;opacity:.42' : 'transparent')) + '"><i></i><span>23:26:' + t + '</span>' + s + '</div>').join('')
      get('time').textContent = tv.toFixed(2) + ' s'
      get('bar').style.width = Math.max(0, Math.min(100, tv / 6.58 * 100)) + '%'
      get('bar').style.background = dead ? '#ff806c' : ''
    }
  }, { vt: VT, at: AT })
  for (const n of (process.argv.length > 3 ? process.argv.slice(3).map(Number) : Array.from({ length: 79 }, (_, i) => i))) {
    await page.evaluate(n => window.frame(n), n)
    await page.screenshot({ path: DIR + '/out/f_' + String(n).padStart(2, '0') + '.png' })
  }
  await browser.close()
})().catch(e => { console.error(e); process.exit(1) })
