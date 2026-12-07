"""Minimal web UI for Engendrix (stdlib only).

Run with ``engendrix web --port 3000`` and open http://localhost:3000.
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from engendrix import __version__
from engendrix.agents.agent import SecurityAgent
from engendrix.llm.client import LLMClient
from engendrix.report.store import FindingStore
from engendrix.tools.http import host_of, normalize_url
from engendrix.tools.registry import Context

_LOCK = threading.Lock()


def run_web_scan(target: str, mode: str = "balanced", max_steps: int = 20) -> dict:
    target = normalize_url(target)
    store = FindingStore()
    ctx = Context(target=target, findings=store, scope_hosts={host_of(target)},
                  dry_run=False)
    llm = LLMClient()
    steps: list[str] = []

    def on_event(kind: str, data: dict) -> None:
        if kind == "tool_call":
            steps.append(data["name"])

    agent = SecurityAgent(llm, ctx, max_steps=max_steps, on_event=on_event)
    result = agent.run(mode=mode)
    return {
        "target": target,
        "engine": f"LLM ({llm.model})" if llm.available else "offline deterministic",
        "summary": result.summary or "Assessment complete.",
        "steps": steps,
        "counts": store.counts(),
        "findings": [asdict(f) for f in store.all()],
    }


_PAGE = """<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Engendrix</title>
<style>
:root{--bg:#0b0f17;--card:#131a26;--fg:#e6edf3;--mut:#8b98a9;--acc:#7c5cff}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:900px;margin:0 auto;padding:40px 20px}
h1{margin:0;font-size:2.4rem;background:linear-gradient(90deg,#7c5cff,#00d4ff);-webkit-background-clip:text;color:transparent}
p.sub{color:var(--mut);margin:6px 0 28px}
form{display:flex;gap:10px;flex-wrap:wrap}
input,select,button{font:inherit;padding:12px 14px;border-radius:10px;border:1px solid #2a3445;background:var(--card);color:var(--fg)}
input{flex:1;min-width:240px}button{background:var(--acc);border:none;cursor:pointer;font-weight:600}
button:disabled{opacity:.5;cursor:wait}
.card{background:var(--card);border:1px solid #1f2937;border-radius:12px;padding:16px;margin-top:14px}
.badges span{display:inline-block;padding:4px 10px;border-radius:99px;margin:4px 6px 0 0;font-size:.85rem;font-weight:600}
.Critical{background:#7f1d1d}.High{background:#9a3412}.Medium{background:#854d0e}.Low{background:#1e3a8a}.Info,.None{background:#374151}
details summary{cursor:pointer;font-weight:600}details .meta{color:var(--mut);font-size:.9rem;margin:8px 0}
pre{white-space:pre-wrap;background:#0b0f17;padding:10px;border-radius:8px;font-size:.85rem;overflow:auto}
.warn{color:var(--mut);font-size:.85rem;margin-top:10px}
</style></head><body><main>
<h1>Engendrix</h1>
<p class="sub">Pruebas de seguridad de aplicaciones con IA &middot; v__VERSION__</p>
<form id="f">
<input id="t" placeholder="https://tu-sitio.com" required>
<select id="m"><option value="passive">Pasivo</option><option value="balanced" selected>Balanceado</option><option value="deep">Profundo</option></select>
<button id="b">Escanear</button>
</form>
<p class="warn">⚠️ Escanea solo sitios que sean tuyos o para los que tengas permiso.</p>
<div id="out"></div>
</main><script>
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
f.onsubmit=async e=>{e.preventDefault();b.disabled=true;b.textContent='Escaneando…';
out.innerHTML='<div class="card">Analizando '+esc(t.value)+' …</div>';
try{const r=await fetch('api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:t.value,mode:m.value})});
const d=await r.json();if(!r.ok)throw new Error(d.error||r.status);
const order=['Critical','High','Medium','Low','Info'];
let h='<div class="card"><b>Objetivo:</b> '+esc(d.target)+'<br><b>Motor:</b> '+esc(d.engine)+'<br><b>Pasos:</b> '+esc(d.steps.join(' → ')||'-')+
'<div class="badges">'+order.filter(s=>d.counts[s]).map(s=>'<span class="'+s+'">'+s+': '+d.counts[s]+'</span>').join('')+'</div>'+
'<p>'+esc(d.summary)+'</p></div>';
if(!d.findings.length)h+='<div class="card">Sin hallazgos ✅</div>';
for(const x of d.findings)h+='<div class="card"><details><summary><span class="badges"><span class="'+esc(x.severity)+'">'+esc(x.severity)+(x.cvss_score?' '+x.cvss_score.toFixed(1):'')+'</span></span>'+esc(x.title)+'</summary>'+
'<div class="meta">'+[x.owasp,x.cwe,x.target].filter(Boolean).map(esc).join(' · ')+'</div><p>'+esc(x.description)+'</p>'+
(x.evidence?'<pre>'+esc(x.evidence)+'</pre>':'')+(x.remediation?'<p><b>Solución:</b> '+esc(x.remediation)+'</p>':'')+'</details></div>';
out.innerHTML=h;}catch(err){out.innerHTML='<div class="card">Error: '+esc(err.message)+'</div>'}
b.disabled=false;b.textContent='Escanear'};
</script></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: dict) -> None:
        self._send(code, json.dumps(data).encode("utf-8"), "application/json")

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?")[0] in ("/", "/index.html"):
            page = _PAGE.replace("__VERSION__", __version__)
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
        elif self.path == "/health":
            self._json(200, {"ok": True})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self.path.endswith("/api/scan"):
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length) or b"{}")
            target = str(data.get("target", "")).strip()
            mode = data.get("mode", "balanced")
            if not target:
                raise ValueError("Falta el objetivo")
            if mode not in ("passive", "balanced", "deep"):
                mode = "balanced"
            with _LOCK:
                result = run_web_scan(target, mode=mode)
            self._json(200, result)
        except Exception as exc:  # report errors to the UI
            self._json(400, {"error": str(exc)})

    def log_message(self, fmt: str, *args) -> None:
        pass


def serve(host: str = "0.0.0.0", port: int = 3000) -> None:
    server = ThreadingHTTPServer((host, port), _Handler)
    print(f"Engendrix web UI → http://localhost:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
