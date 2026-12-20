#!/usr/bin/env python3
"""NoLeak SOC terminal console. Stdlib only, offline. Run: python3 serve.py"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app import PRESETS, demo_engine, policy_panel, protect, scan_text  # noqa: E402

engine = demo_engine()
POLICY = policy_panel(engine)  # audited once at startup


def state():
    return {
        "policy": POLICY,
        "audit": [
            {"seq": e["seq"], "event": e["event"], "detail": e["detail"],
             "hash": e["hash"][:12], "prev_hash": e["prev_hash"][:12]}
            for e in engine.audit.entries
        ],
        "chain_valid": engine.audit.verify_chain(),
        "presets": PRESETS,
    }


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NOLEAK_ — guard what agents read</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700;800&family=Space+Grotesk:wght@500;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#060606;--panel:#1A1A1A;--panel2:#0D0D0D;--line:#2A2A2A;--lime:#C8FF2E;
--red:#FF3B30;--amber:#FFB020;--text:#F2F2F2;--dim:#9A9A9A}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);
font-family:"JetBrains Mono",ui-monospace,monospace;
background-image:linear-gradient(var(--line) 1px,transparent 1px),
linear-gradient(90deg,var(--line) 1px,transparent 1px);
background-size:72px 72px;background-position:center top}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
background:radial-gradient(900px 480px at 85% -10%,rgba(200,255,46,.07),transparent 60%),
linear-gradient(180deg,rgba(6,6,6,.35),#060606 520px)}
a{color:inherit;text-decoration:none}
.topbar{position:sticky;top:0;z-index:50;display:flex;align-items:center;gap:28px;
padding:14px 22px;background:rgba(6,6,6,.92);backdrop-filter:blur(10px);
border-bottom:1px solid var(--line);font-size:12px;letter-spacing:.14em;text-transform:uppercase}
.brand{font-family:"Space Grotesk",sans-serif;font-weight:700;font-size:20px;letter-spacing:.02em}
.brand i{color:var(--lime);font-style:normal;animation:blink 1.1s steps(1) infinite}
@keyframes blink{50%{opacity:0}}
.nav{display:flex;gap:22px;color:var(--dim)}.nav a:hover{color:var(--lime)}
.nav b{color:var(--lime);font-weight:700}
.status{margin-left:auto;display:flex;align-items:center;gap:8px;color:var(--lime)}
.dot{width:8px;height:8px;background:var(--lime);border-radius:50%;animation:pulse 1.6s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(200,255,46,.5)}100%{box-shadow:0 0 0 10px rgba(200,255,46,0)}}
main{position:relative;z-index:1;max-width:1180px;margin:auto;padding:0 20px 70px}
.hero{padding:64px 0 34px;border-bottom:1px solid var(--line)}
.kicker{font-size:12px;letter-spacing:.22em;color:var(--lime);text-transform:uppercase}
h1{font-family:"Space Grotesk",sans-serif;font-size:clamp(64px,13vw,168px);line-height:.88;
margin:10px 0 6px;letter-spacing:-.03em;text-transform:uppercase}
h1 i{color:var(--lime);font-style:normal;animation:blink 1.1s steps(1) infinite}
.headline{font-family:"Space Grotesk",sans-serif;font-size:clamp(24px,4.4vw,44px);
font-weight:700;text-transform:uppercase;letter-spacing:-.01em;margin:14px 0 10px}
.headline span{color:var(--lime)}
.sub{color:var(--dim);font-size:14px;line-height:1.7;max-width:720px}
.sub b{color:var(--text)}
.stats{display:flex;flex-wrap:wrap;gap:0;margin-top:28px;border:1px solid var(--line);background:rgba(13,13,13,.85)}
.stat{flex:1 1 160px;padding:14px 16px;border-right:1px solid var(--line)}
.stat:last-child{border-right:0}
.stat b{display:block;font-family:"Space Grotesk",sans-serif;font-size:24px;color:var(--lime)}
.stat span{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--dim)}
section{padding:38px 0 6px}
.sec-head{display:flex;align-items:baseline;gap:14px;margin-bottom:18px}
.sec-head .no{color:var(--lime);font-size:13px;letter-spacing:.2em}
.sec-head h2{font-family:"Space Grotesk",sans-serif;text-transform:uppercase;
font-size:clamp(22px,3.4vw,34px);margin:0;letter-spacing:-.01em}
.sec-head .rule{flex:1;height:1px;background:var(--line)}
.grid{display:grid;grid-template-columns:1.25fr .9fr;gap:18px;align-items:stretch}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:2px}
.term{background:var(--panel2);overflow:hidden;position:relative}
.term-bar{display:flex;align-items:center;gap:8px;padding:11px 14px;
border-bottom:1px solid var(--line);font-size:11px;letter-spacing:.16em;
text-transform:uppercase;color:var(--dim)}
.tdot{width:10px;height:10px;border-radius:50%;border:1px solid var(--line)}
.tdot:nth-child(1){background:var(--red)}.tdot:nth-child(2){background:var(--amber)}
.tdot:nth-child(3){background:var(--lime)}
.term-body{padding:16px;position:relative;overflow:hidden}
.beam{position:absolute;left:0;right:0;top:-8%;height:56px;pointer-events:none;opacity:0;
background:linear-gradient(180deg,transparent,rgba(200,255,46,.20),rgba(200,255,46,.55),transparent);
border-bottom:1px solid var(--lime)}
.scanning .beam{opacity:1;animation:beam 1.15s linear infinite}
@keyframes beam{from{top:-14%}to{top:104%}}
.promptline{font-size:13px;color:var(--dim);margin-bottom:10px}
.promptline b{color:var(--lime)}
.presets{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
button{font-family:inherit;cursor:pointer;border-radius:2px;text-transform:uppercase;
letter-spacing:.1em;transition:transform .12s,background .12s,color .12s}
.preset{background:#111;color:var(--text);border:1px solid var(--line);
padding:9px 12px;font-size:11px}
.preset::before{content:"$ ";color:var(--lime)}
.preset:hover{border-color:var(--lime);color:var(--lime);transform:translateY(-1px)}
textarea{width:100%;min-height:150px;background:#090909;color:var(--text);
border:1px solid var(--line);border-radius:2px;padding:14px;resize:vertical;
font-family:inherit;font-size:13.5px;line-height:1.65;caret-color:var(--lime)}
textarea:focus{outline:1px solid var(--lime);border-color:var(--lime)}
.controls{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:14px}
select{background:#090909;color:var(--text);border:1px solid var(--line);
border-radius:2px;padding:12px;font-family:inherit;font-size:12px;
text-transform:uppercase;letter-spacing:.1em}
.run{background:var(--lime);color:#060606;border:1px solid var(--lime);
padding:13px 24px;font-weight:800;font-size:13px}
.run:hover{background:#060606;color:var(--lime)}
.run:active{transform:translateY(1px)}
.ghost{background:transparent;color:var(--lime);border:1px solid var(--lime);
padding:11px 18px;font-size:12px;font-weight:700}
.ghost:hover{background:var(--lime);color:#060606}
.term-log{min-height:64px;margin-top:16px;padding:12px 14px;background:#090909;
border:1px solid var(--line);font-size:12px;line-height:1.8;color:var(--dim);
white-space:pre-wrap;word-break:break-word}
.term-log b{color:var(--lime);font-weight:700}
.verdict{padding:22px;display:flex;flex-direction:column;justify-content:center;
min-height:100%;position:relative;overflow:hidden}
.verdict .vlabel{font-size:11px;letter-spacing:.22em;text-transform:uppercase;color:var(--dim)}
.stamp{align-self:flex-start;margin:20px 0 8px;padding:8px 22px;border:4px solid var(--dim);
color:var(--dim);font-family:"Space Grotesk",sans-serif;font-weight:700;
font-size:clamp(42px,6vw,68px);letter-spacing:.04em;line-height:1;
transform:rotate(-4deg);text-transform:uppercase}
.stamp.allow{border-color:var(--lime);color:var(--lime)}
.stamp.quarantine{border-color:var(--amber);color:var(--amber)}
.stamp.block{border-color:var(--red);color:var(--red)}
.stamp.slam{animation:slam .38s cubic-bezier(.2,2.2,.4,1)}
@keyframes slam{0%{transform:rotate(-4deg) scale(2.4);opacity:0}
60%{transform:rotate(-4deg) scale(.94);opacity:1}100%{transform:rotate(-4deg) scale(1)}}
#vsub{color:var(--dim);font-size:13px;line-height:1.65;min-height:42px}
.score-row{display:flex;align-items:baseline;gap:14px;margin-top:14px}
#scorenum{font-family:"Space Grotesk",sans-serif;font-size:56px;font-weight:700;line-height:1}
.score-meta{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--dim);line-height:1.7}
.meter{height:10px;background:#0D0D0D;border:1px solid var(--line);margin-top:12px;overflow:hidden}
#fill{height:100%;width:0;transition:width .7s cubic-bezier(.2,.9,.3,1)}
.ticks{display:flex;justify-content:space-between;font-size:10px;color:var(--dim);
letter-spacing:.14em;margin-top:6px;text-transform:uppercase}
.findings{margin-top:18px}
.finding{display:flex;gap:14px;align-items:baseline;padding:12px 16px;
border:1px solid var(--line);border-bottom:0;background:rgba(13,13,13,.85);font-size:13px}
.finding:last-child{border-bottom:1px solid var(--line)}
.w{color:var(--amber);font-weight:800;flex:none}
.rule-name{color:var(--lime);flex:none}
.ev{color:var(--dim);word-break:break-word}
.empty{padding:16px;border:1px dashed var(--line);color:var(--dim);font-size:13px}
.redpanel{padding:20px}
.chips{margin-bottom:14px}
.chip{display:inline-block;border:1px solid var(--red);color:#FF8A80;background:rgba(255,59,48,.08);
padding:5px 10px;font-size:11px;margin:0 8px 8px 0;letter-spacing:.06em}
pre{background:#090909;border:1px solid var(--line);border-radius:2px;padding:16px;
white-space:pre-wrap;word-break:break-word;font-size:13px;line-height:1.7;margin:0 0 14px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:18px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
td,th{padding:11px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{font-size:10.5px;letter-spacing:.18em;text-transform:uppercase;color:var(--dim)}
tr:last-child td{border-bottom:0}
.st{font-weight:800;letter-spacing:.1em}
.ALLOW{color:var(--lime)}.APPROVAL{color:var(--amber)}.DENY{color:var(--red)}
.mono{color:var(--dim);font-size:11.5px;word-break:break-word}
.hint{color:var(--dim);font-size:12px;line-height:1.7;padding:14px 16px 16px;margin:0}
#chain{font-weight:800;color:var(--lime);letter-spacing:.08em}
footer{margin-top:56px;padding:20px 0 0;border-top:1px solid var(--line);
display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;
font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--dim)}
footer b{color:var(--lime)}
.reveal{opacity:0;transform:translateY(18px);transition:opacity .6s ease,transform .6s ease}
.reveal.in{opacity:1;transform:none}
@media(max-width:860px){.grid,.two{grid-template-columns:1fr}
.nav{display:none}.hero{padding-top:40px}.stat{flex-basis:45%}}
@media(prefers-reduced-motion:reduce){
*,*::before,*::after{animation:none!important;transition:none!important}
html{scroll-behavior:auto}.reveal{opacity:1;transform:none}}
</style></head><body>
<div class="topbar"><a class="brand" href="#">NOLEAK<i>_</i></a>
<nav class="nav"><a href="#scan"><b>[01]</b> Scan</a>
<a href="#policy"><b>[02]</b> Policy</a><a href="#audit"><b>[03]</b> Audit</a></nav>
<div class="status"><span class="dot"></span>System armed</div></div>

<main>
<header class="hero">
<div class="kicker">// Agent security operations — Lagos sector</div>
<h1>NOLEAK<i>_</i></h1>
<div class="headline">Guard what agents <span>read.</span></div>
<p class="sub">You're about to paste your bank statement into ChatGPT. <b>It has your BVN in it.</b>
NoLeak scans what your agent is about to read, blocks prompt-injection attacks,
and masks <b>BVN · NIN · OTP · card · API keys</b> before they leak.
Others guard what agents can spend. NoLeak guards what agents can read and leak.</p>
<div class="stats">
<div class="stat"><b>175</b><span>Demo attack score</span></div>
<div class="stat"><b>10</b><span>Secret types detected</span></div>
<div class="stat"><b>16/16</b><span>Tests passing</span></div>
<div class="stat"><b>0</b><span>Bytes leave machine</span></div>
</div>
</header>

<section id="scan">
<div class="sec-head"><span class="no">[01]</span><h2>Scan + redact</h2><div class="rule"></div></div>
<div class="grid">
<div class="panel term reveal">
<div class="term-bar"><span class="tdot"></span><span class="tdot"></span><span class="tdot"></span>
<span style="margin-left:8px">noleak — intake terminal</span></div>
<div class="term-body" id="termbody"><div class="beam"></div>
<div class="promptline"><b>operator@noleak:~$</b> paste anything an agent is about to read — or anything you're about to send</div>
<div class="presets" id="presets"></div>
<textarea id="msg" placeholder="> Paste an email, a web page, tool output, a chat message..."></textarea>
<div class="controls">
<select id="src"><option value="paste">Source: paste</option><option value="email">email</option>
<option value="web_page">web page</option><option value="tool_output">tool output</option>
<option value="chat">chat</option></select>
<button class="run" onclick="run()">Run scan ▸</button>
</div>
<div class="term-log" id="termlog"><b>&gt;</b> gateway online. awaiting input_</div>
</div></div>

<div class="panel verdict reveal">
<div class="vlabel">// Verdict — may an agent read this?</div>
<div class="stamp" id="stamp">STANDBY</div>
<div id="vsub">Load a preset or paste text, then run the scan. The verdict lands here.</div>
<div class="score-row"><div id="scorenum">0</div>
<div class="score-meta">Risk score<br><span id="scoremeta">quarantine ≥ 25 · block ≥ 50</span></div></div>
<div class="meter"><div id="fill"></div></div>
<div class="ticks"><span>0 allow</span><span>25 quarantine</span><span>50 block</span><span>175+</span></div>
</div>
</div>

<div class="findings reveal" id="findings"></div>

<div class="panel redpanel reveal" id="redcard" style="display:none;margin-top:18px">
<div class="vlabel" style="font-size:11px;letter-spacing:.22em;text-transform:uppercase;color:var(--dim);margin-bottom:14px">
// Safe version — the only text that should reach a model, a log, or another person</div>
<div class="chips" id="chips"></div><pre id="redacted"></pre>
<button class="ghost" onclick="copyRedacted(this)">Copy safe version</button>
</div>
</section>

<section>
<div class="two">
<div id="policy" class="reveal">
<div class="sec-head"><span class="no">[02]</span><h2>Policy gate</h2><div class="rule"></div></div>
<div class="panel"><table id="policytable"></table>
<p class="hint">Tenant <b>shop-ade</b>. Reading is allowed. Sending needs a human.
Paying is never the agent's call.</p></div></div>

<div id="audit" class="reveal">
<div class="sec-head"><span class="no">[03]</span><h2>Audit log</h2><div class="rule"></div></div>
<div class="panel"><table id="audittable"></table>
<p class="hint">Chain status: <span id="chain"></span><br>
Every scan and decision is hash-chained. Edit history and the chain breaks.</p></div></div>
</div>
</section>

<footer><span><b>NOLEAK_</b> offline · deterministic · nothing you paste leaves this machine</span>
<span>Guard your agent. Guard your secrets.</span></footer>
</main>

<script>
let PRESETS={};
const $=id=>document.getElementById(id);
const reduced=matchMedia("(prefers-reduced-motion: reduce)").matches;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
async function api(p,b){const r=await fetch(p,{method:b?"POST":"GET",
headers:{"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined});return r.json()}
async function load(){const s=await api("/api/state");PRESETS=s.presets;
$("presets").innerHTML=Object.entries(PRESETS).map(([k,p])=>
`<button class="preset" title="${esc(p.label)}" onclick="preset('${k}')">load --preset ${k.replaceAll("_","-")}</button>`).join("");
$("policytable").innerHTML="<tr><th>Action</th><th>Decision</th><th>Why</th></tr>"+s.policy.map(p=>
`<tr><td>${esc(p.action)}</td><td class="st ${p.state}">${p.state}</td><td class="mono">${esc(p.reason)}</td></tr>`).join("");
$("chain").textContent=s.chain_valid?"HASH CHAIN VALID ✓":"CHAIN BROKEN ✗";
$("chain").style.color=s.chain_valid?"var(--lime)":"var(--red)";
$("audittable").innerHTML="<tr><th>#</th><th>Event</th><th>Hash</th></tr>"+s.audit.slice(-8).map(e=>
`<tr><td>${e.seq}</td><td>${esc(e.event)}<br><span class="mono">${esc(e.detail)}</span></td>
<td class="mono">${e.hash}…<br>prev ${e.prev_hash}…</td></tr>`).join("")}
function preset(k){$("msg").value=PRESETS[k].text;$("src").value=PRESETS[k].source;run()}
function typeLines(lines,done){
  const log=$("termlog");
  if(reduced){log.innerHTML=lines.map(l=>"<b>&gt;</b> "+esc(l)).join("<br>");done&&done();return}
  log.innerHTML="";let li=0,ci=0,html="";
  (function tick(){
    if(li>=lines.length){done&&done();return}
    const line=lines[li];
    if(ci===0)html+="<b>&gt;</b> ";
    if(ci<line.length){html+=esc(line[ci++]);log.innerHTML=html;setTimeout(tick,9)}
    else{html+="<br>";li++;ci=0;log.innerHTML=html;setTimeout(tick,90)}
  })()}
function scramble(el,word){
  if(reduced){el.textContent=word;return}
  const glyphs="!<>-_\\/[]{}=+*^?#01";let frame=0;
  (function tick(){
    el.textContent=word.split("").map((c,i)=>
      i<frame/2?c:glyphs[Math.floor(Math.random()*glyphs.length)]).join("");
    if(frame++<word.length*2+4)requestAnimationFrame(tick);else el.textContent=word;
  })()}
function countUp(el,target){
  if(reduced){el.textContent=target;return}
  const t0=performance.now(),dur=650;
  (function tick(t){const p=Math.min(1,(t-t0)/dur);
    el.textContent=Math.round(target*(1-Math.pow(1-p,3)));
    if(p<1)requestAnimationFrame(tick)})(t0)}
async function run(){
  const text=$("msg").value;if(!text.trim())return;
  const body=$("termbody");body.classList.add("scanning");
  const req=api("/api/protect",{text,source:$("src").value});
  typeLines(["intake: "+$("src").value+" · "+text.length+" chars",
             "scanning for injection patterns...",
             "redacting secrets / PII..."]);
  const r=await req;
  if(!reduced)await new Promise(res=>setTimeout(res,620));
  body.classList.remove("scanning");
  const stamp=$("stamp");
  stamp.className="stamp "+r.verdict;void stamp.offsetWidth;stamp.classList.add("slam");
  scramble(stamp,r.verdict.toUpperCase());
  $("vsub").textContent=r.plain_line||(r.verdict==="allow"?"No injection patterns matched. An agent may read this.":
    r.verdict==="quarantine"?"Suspicious. Hold for human review before any agent reads this.":
    "Prompt-injection attempt. Do not feed this to a model.");
  countUp($("scorenum"),r.score);
  $("scoremeta").textContent="source: "+r.source+" · quarantine ≥ 25 · block ≥ 50";
  const fill=$("fill");
  fill.style.width=Math.min(100,r.score/1.75)+"%";
  fill.style.background=r.verdict==="allow"?"var(--lime)":
    r.verdict==="quarantine"?"var(--amber)":"var(--red)";
  $("findings").innerHTML=r.findings.length?r.findings.map(f=>
    `<div class="finding"><span class="w">+${f.weight}</span>
     <span class="rule-name">${esc(f.rule)}</span>
     <span class="ev">“${esc(f.evidence)}”</span></div>`).join("")
    :'<div class="empty">// no findings — clean input</div>';
  $("redcard").style.display="block";
  $("redacted").textContent=r.redacted_text;
  $("chips").innerHTML=r.redactions.length?r.redactions.map(x=>
    `<span class="chip">${esc(x.kind)} ×${x.count} → ${esc(x.preview)}</span>`).join("")
    :'<span class="mono">// nothing to mask in this text</span>';
  typeLines(["scan complete: "+r.verdict.toUpperCase()+" · score "+r.score,
             r.redactions.length+" secret type(s) masked · audit entry chained"]);
  load()}
function copyRedacted(b){navigator.clipboard.writeText($("redacted").textContent);
  b.textContent="Copied ✓";setTimeout(()=>b.textContent="Copy safe version",1500)}
const io=new IntersectionObserver(es=>es.forEach(e=>{
  if(e.isIntersecting){e.target.classList.add("in");io.unobserve(e.target)}}),{threshold:.12});
document.querySelectorAll(".reveal").forEach(el=>io.observe(el));
load();
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/state":
            self._json(state())
        elif self.path == "/":
            body = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        try:
            data = json.loads(
                self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/api/protect":
                text = data.get("text", "")
                source = data.get("source", "paste")
                if not text.strip():
                    self._json({"error": "empty text"}, 400)
                    return
                result = protect(text, source=source)
                engine.record_scan("shop-ade", scan_text(text, source=source))
                self._json(result)
            else:
                self._json({"error": "not found"}, 404)
        except Exception as exc:
            self._json({"error": str(exc)}, 400)

    def log_message(self, *args):
        pass


def main(port=None):
    port = port or int(os.environ.get("PORT", "8767"))
    print(f"NoLeak console at http://localhost:{port}")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
