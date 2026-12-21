"""Black+gold cinematic dashboard + pipeline-map HTML report (single file)."""
import html

def render_html(result: dict) -> str:
    f = result["findings"]; c = result["counts"]; score = result["risk_score"]
    sev_color = {"critical": "#ff4d4d", "high": "#ff8c42", "medium": "#f5c542", "low": "#8fd14f", "info": "#9ad1ff"}
    cards = "".join(
        f"""<article class="card" style="border-left:4px solid {sev_color[x['severity']]}">
        <div class="row"><span class="badge" style="background:{sev_color[x['severity']]}">{x['severity'].upper()}</span>
        <code>{html.escape(x['rule'])}</code><span class="loc">{html.escape(x['file'])}:{x['line']}</span></div>
        <h3>{html.escape(x['title'])}</h3><pre>{html.escape(x['evidence'])}</pre>
        <p class="fix"><b>Fix:</b> {html.escape(x['fix'])}</p></article>""" for x in f) or \
        '<article class="card"><h3>✅ No findings</h3><p class="fix">No fork-CI secret-theft patterns detected.</p></article>'
    danger = "danger" if score >= 40 else "warn" if score >= 15 else "safe"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>CI Fork Guard — Report</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#050505;color:#f3e9cf;font-family:Inter,system-ui,Segoe UI,Arial,sans-serif}}
.layout{{display:grid;grid-template-columns:230px 1fr;min-height:100vh}}
aside{{background:#0b0b0d;border-right:1px solid #3a2f14;padding:26px 20px}}
.logo{{font-size:26px;font-weight:900;letter-spacing:.5px}}.logo span{{color:#d4af37}}
nav a{{display:block;color:#cbbd8f;text-decoration:none;padding:10px 12px;border-radius:10px;margin:6px 0}}
nav a.on{{background:linear-gradient(90deg,#2a2108,#151203);color:#ffd968;border:1px solid #57451a}}
main{{padding:30px 36px;max-width:1180px}}h1{{font-size:42px;margin:0 0 4px}}h1 span{{color:#d4af37}}
.sub{{color:#a99a6d;margin-bottom:24px}}.grid{{display:grid;grid-template-columns:260px 1fr;gap:20px}}
.panel{{background:#0e0e10;border:1px solid #33290f;border-radius:18px;padding:22px;box-shadow:0 20px 60px #000}}
.score{{font-size:84px;font-weight:900;color:#ffd968;line-height:1}}.level{{text-transform:uppercase;letter-spacing:3px;color:#d4af37}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:20px 0}}
.stat{{background:#0e0e10;border:1px solid #33290f;border-radius:16px;padding:18px}}.stat b{{font-size:34px;display:block}}
.map{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:8px}}
.node{{padding:14px 18px;border-radius:14px;border:1px solid #57451a;background:#141106;font-weight:700;text-align:center}}
.node small{{display:block;color:#a99a6d;font-weight:400}}.node.danger{{border-color:#ff4d4d;color:#ffb3b3;background:#2a0808}}
.node.warn{{border-color:#f5c542;color:#ffe9a8}}.node.safe{{border-color:#8fd14f;color:#d8ffc0}}
.arrow{{color:#d4af37;font-size:24px}}.card{{background:#0e0e10;border:1px solid #2b220d;border-radius:16px;padding:18px 20px;margin:14px 0}}
.row{{display:flex;gap:12px;align-items:center}}.badge{{color:#111;font-weight:900;padding:3px 10px;border-radius:99px;font-size:12px}}
code{{color:#ffd968}}.loc{{color:#a99a6d}}pre{{background:#000;border:1px solid #26200f;padding:10px;border-radius:10px;overflow:auto;color:#e8d9a8}}
.fix{{color:#d8caa0;line-height:1.55}}@media(max-width:820px){{.layout{{grid-template-columns:1fr}}aside{{display:none}}.grid,.stats{{grid-template-columns:1fr}}}}
</style></head><body><div class="layout">
<aside><div class="logo">CI <span>FORK</span> GUARD</div><p style="color:#a99a6d">Fork-PR secret-theft auditor</p>
<nav><a class="on" href="#">🛡️ Dashboard</a><a href="#map">🗺️ Pipeline Map</a><a href="#findings">🔎 Findings ({len(f)})</a><a href="#fix">🔧 Fix Panel</a></nav>
<p style="color:#77683f;font-size:13px;margin-top:28px">Read-only · never runs your code · 100% local</p></aside>
<main><h1>Command <span>Dashboard</span></h1><p class="sub">{html.escape(result['root'])} · {len(result['workflows_scanned'])} workflow(s) scanned</p>
<div class="grid"><section class="panel"><div class="level">Risk score</div><div class="score">{score}</div>
<div class="level">{html.escape(result['risk_level'])}</div></section>
<section class="panel" id="map"><div class="level">Pipeline map</div><div class="map">
<div class="node">🍴 Fork PR<small>attacker code</small></div><div class="arrow">→</div>
<div class="node {danger}">⚙️ CI / Preview<small>install + build scripts</small></div><div class="arrow">→</div>
<div class="node {danger}">🔑 Secrets<small>env · tokens · keys</small></div><div class="arrow">→</div>
<div class="node {danger}">💥 Theft<small>exfiltration</small></div></div>
<p class="fix" id="fix"><b>Golden rule:</b> fork code and secrets must never be in the same job. Build untrusted code with zero secrets; deploy only from trusted refs.</p></section></div>
<div class="stats">
<div class="stat"><b style="color:#ff4d4d">{c['critical']}</b>Critical</div>
<div class="stat"><b style="color:#ff8c42">{c['high']}</b>High</div>
<div class="stat"><b style="color:#f5c542">{c['medium']}</b>Medium</div>
<div class="stat"><b style="color:#8fd14f">{c['low']+c['info']}</b>Low / Info</div></div>
<h2 id="findings">Findings</h2>{cards}
<p style="color:#77683f">CI Fork Guard v1.0.0 · defensive, read-only · suppressed by allowlist: {result['suppressed_by_allowlist']}</p>
</main></div></body></html>"""
