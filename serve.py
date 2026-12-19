#!/usr/bin/env python3
"""NoLeak security console. Stdlib only, offline. Run: python3 serve.py"""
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
<title>NoLeak — guard your agent. Guard your secrets.</title><style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;
background:radial-gradient(1000px 500px at 80% -10%,#123524 0,#050a08 55%);color:#e9f6ee;min-height:100vh}
main{max-width:980px;margin:auto;padding:28px 16px 64px}
header{display:flex;gap:14px;align-items:center}.logo{width:52px;height:52px;flex:none}
h1{font-size:40px;margin:0;letter-spacing:-.5px}h1 span{color:#2ee06f}
.tag{color:#9fc7ab;margin:2px 0 0;font-size:16px}
.badges{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0 4px}
.badge{font-size:12px;padding:5px 10px;border:1px solid #1f4630;border-radius:99px;color:#bff0d0;background:#0a1a11}
.card{background:rgba(10,26,17,.92);border:1px solid #1d3a28;border-radius:18px;padding:18px;margin:16px 0;
box-shadow:0 12px 40px rgba(0,0,0,.45)}
textarea{width:100%;min-height:118px;padding:14px;border-radius:12px;border:1px solid #2a4d36;
background:#050d08;color:#fff;font-size:15px;font-family:ui-monospace,monospace;resize:vertical}
button{background:#2ee06f;color:#04140a;border:0;border-radius:10px;padding:12px 18px;font-weight:800;
cursor:pointer;margin:8px 8px 0 0;font-size:15px}button:hover{filter:brightness(1.08)}
button.ghost{background:#12291a;color:#bff0d0;border:1px solid #245138;font-weight:600}
.preset{font-size:13px;padding:9px 12px}
select{background:#050d08;color:#e9f6ee;border:1px solid #2a4d36;border-radius:10px;padding:11px;margin-top:8px}
#verdict{display:none;border-radius:18px;padding:20px;margin:16px 0;border:1px solid}
#verdict.allow{display:block;background:#07240f;border-color:#2ee06f}
#verdict.quarantine{display:block;background:#2a1f05;border-color:#ffd166}
#verdict.block{display:block;background:#2b0a0a;border-color:#ff5d5d}
#vword{font-size:52px;font-weight:900;letter-spacing:1px;line-height:1}
.allow #vword{color:#2ee06f}.quarantine #vword{color:#ffd166}.block #vword{color:#ff5d5d}
#vsub{color:#cfe8d8;margin-top:6px}
.meter{height:12px;background:#10261a;border-radius:99px;margin:14px 0 4px;overflow:hidden}
#fill{height:100%;width:0;border-radius:99px;transition:width .6s ease}
.finding{display:flex;gap:10px;align-items:baseline;padding:9px 0;border-bottom:1px solid #1d3a28;font-size:14px}
.w{font-weight:800;color:#ffd166;flex:none}.rule{font-family:ui-monospace,monospace;color:#bff0d0;flex:none}
.ev{color:#9fc7ab;word-break:break-word}
pre{background:#050d08;border:1px solid #2a4d36;border-radius:12px;padding:14px;white-space:pre-wrap;
word-break:break-word;font-size:14px;line-height:1.55}
.chip{display:inline-block;background:#3a1414;border:1px solid #7a2b2b;color:#ffb3b3;border-radius:99px;
padding:4px 10px;font-size:12px;margin:0 6px 6px 0;font-family:ui-monospace,monospace}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media(max-width:760px){.grid{grid-template-columns:1fr}}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:8px 6px;border-bottom:1px solid #1d3a28;text-align:left;vertical-align:top}
.st{font-weight:900}.ALLOW{color:#2ee06f}.APPROVAL{color:#ffd166}.DENY{color:#ff5d5d}
.mono{font-family:ui-monospace,monospace;color:#9fc7ab;font-size:12px}
h3{margin:0 0 10px}.hint{color:#9fc7ab;font-size:13px}
#chain{font-weight:800;color:#2ee06f}
</style></head><body><main>
<header><svg class="logo" viewBox="0 0 100 100"><path d="M50 4 L88 16 V46 C88 72 72 88 50 97 C28 88 12 72 12 46 V16 Z" fill="#0d2b18" stroke="#2ee06f" stroke-width="5"/><path d="M32 50 L45 63 L70 36" fill="none" stroke="#2ee06f" stroke-width="8" stroke-linecap="round" stroke-linejoin="round"/></svg>
<div><h1>No<span>Leak</span></h1><p class="tag">Everyone is building agents. Almost nobody is guarding them.</p></div></header>
<div class="badges"><span class="badge">Prompt-injection scanner</span><span class="badge">BVN · NIN · OTP · card redaction</span>
<span class="badge">Policy gate for agent actions</span><span class="badge">Hash-chained audit</span><span class="badge">100% offline — nothing you paste leaves this machine</span></div>

<div class="card"><h3>Paste anything an agent is about to read — or anything you're about to send</h3>
<div id="presets"></div>
<textarea id="msg" placeholder="Paste an email, a web page, tool output, a chat message..."></textarea><br>
<select id="src"><option value="paste">Source: paste</option><option value="email">email</option>
<option value="web_page">web page</option><option value="tool_output">tool output</option><option value="chat">chat</option></select>
<button onclick="run()">Scan + redact</button>
<p class="hint">Verdict = may an agent read this? Redacted text = the only version that should reach a model, a log, or another person.</p></div>

<div id="verdict"><div id="vword"></div><div id="vsub"></div>
<div class="meter"><div id="fill"></div></div><div class="hint" id="score"></div>
<div id="findings"></div></div>

<div class="card" id="redcard" style="display:none"><h3>Safe version — secrets masked</h3>
<div id="chips"></div><pre id="redacted"></pre>
<button class="ghost" onclick="copyRedacted(this)">Copy safe version</button></div>

<div class="grid">
<div class="card"><h3>Policy gate — tenant shop-ade</h3><table id="policy"></table>
<p class="hint">Reading is allowed. Sending needs a human. Paying is never the agent's call.</p></div>
<div class="card"><h3>Audit log — <span id="chain"></span></h3><table id="audit"></table>
<p class="hint">Every scan and decision is hash-chained. Edit history and the chain breaks.</p></div>
</div>
</main><script>
let PRESETS={};
const $=id=>document.getElementById(id);
async function api(p,b){const r=await fetch(p,{method:b?"POST":"GET",headers:{"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined});return r.json()}
async function load(){const s=await api("/api/state");PRESETS=s.presets;
$("presets").innerHTML=Object.entries(PRESETS).map(([k,p])=>
`<button class="ghost preset" onclick="preset('${k}')">${p.label}</button>`).join("");
$("policy").innerHTML="<tr><th>Action</th><th>Decision</th><th>Why</th></tr>"+s.policy.map(p=>
`<tr><td class="mono">${p.action}</td><td class="st ${p.state}">${p.state}</td><td>${p.reason}</td></tr>`).join("");
$("chain").textContent=s.chain_valid?"hash chain valid ✓":"CHAIN BROKEN ✗";
$("chain").style.color=s.chain_valid?"#2ee06f":"#ff5d5d";
$("audit").innerHTML="<tr><th>#</th><th>Event</th><th>Hash</th></tr>"+s.audit.slice(-8).map(e=>
`<tr><td>${e.seq}</td><td>${e.event}<br><span class="mono">${e.detail}</span></td><td class="mono">${e.hash}…<br>prev ${e.prev_hash}…</td></tr>`).join("")}
function preset(k){$("msg").value=PRESETS[k].text;$("src").value=PRESETS[k].source;run()}
async function run(){if(!$("msg").value.trim())return;
const r=await api("/api/protect",{text:$("msg").value,source:$("src").value});
const v=$("verdict");v.className=r.verdict;
$("vword").textContent=r.verdict.toUpperCase();
$("vsub").textContent=r.verdict==="allow"?"No injection patterns matched. An agent may read this.":
r.verdict==="quarantine"?"Suspicious. Hold for human review before any agent reads this.":
"Prompt-injection attempt. Do not feed this to a model.";
$("fill").style.width=Math.min(100,r.score/1.75)+"%";
$("fill").style.background=r.verdict==="allow"?"#2ee06f":r.verdict==="quarantine"?"#ffd166":"#ff5d5d";
$("score").textContent="Risk score "+r.score+"  ·  quarantine at 25  ·  block at 50  ·  source: "+r.source;
$("findings").innerHTML=r.findings.length?r.findings.map(f=>
`<div class="finding"><span class="w">+${f.weight}</span><span class="rule">${f.rule}</span><span class="ev">“${f.evidence}”</span></div>`).join("")
:'<div class="finding"><span class="ev">No findings.</span></div>';
$("redcard").style.display="block";$("redacted").textContent=r.redacted_text;
$("chips").innerHTML=r.redactions.length?r.redactions.map(x=>
`<span class="chip">${x.kind} ×${x.count} → ${x.preview}</span>`).join("")
:'<span class="hint">Nothing to mask in this text.</span>';
load()}
function copyRedacted(b){navigator.clipboard.writeText($("redacted").textContent);b.textContent="Copied ✓";setTimeout(()=>b.textContent="Copy safe version",1500)}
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
    import os
    port = port or int(os.environ.get("PORT", "8767"))
    print(f"NoLeak console at http://localhost:{port}")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
