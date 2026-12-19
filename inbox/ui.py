"""Single-page web UI for Inbox (vanilla JS, no external assets)."""

WEB_UI = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Inbox — agent mail for machines</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--panel2:#1e222b;--line:#2a2f3a;--text:#e8eaf0;--muted:#8b93a7;
--ok:#3fb950;--warn:#d29922;--bad:#f85149;--accent:#58a6ff;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 -apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:14px 20px;border-bottom:1px solid var(--line);background:var(--panel)}
header h1{font-size:16px;margin:0;letter-spacing:.2px}header .sub{color:var(--muted);font-size:12px}
.stats{display:flex;gap:10px;padding:12px 20px;flex-wrap:wrap;border-bottom:1px solid var(--line);background:var(--bg)}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:120px}
.stat .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.4px}
.stat .v{font-size:18px;font-weight:600;margin-top:2px}
main{display:grid;grid-template-columns:minmax(320px,420px) 1fr;gap:0;height:calc(100vh - 142px)}
#list{border-right:1px solid var(--line);overflow:auto}
.item{padding:12px 16px;border-bottom:1px solid var(--line);cursor:pointer}
.item:hover{background:var(--panel)}.item.sel{background:var(--panel2)}
.item .top{display:flex;justify-content:space-between;gap:8px;align-items:center}
.item .subj{font-weight:600;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.item .from{color:var(--muted);font-size:12px;margin-top:2px}
.badge{font-size:10px;padding:2px 6px;border-radius:999px;border:1px solid var(--line);text-transform:uppercase;letter-spacing:.3px;white-space:nowrap}
.b-ok{color:var(--ok);border-color:rgba(63,185,80,.4)}.b-warn{color:var(--warn);border-color:rgba(210,153,34,.4)}
.b-bad{color:var(--bad);border-color:rgba(248,81,73,.4)}.b-mut{color:var(--muted)}
#detail{overflow:auto;padding:20px 24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:14px}
.card h3{margin:0 0 8px;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px}
.mono{font-family:var(--mono);font-size:12px;word-break:break-all}
.prose{background:var(--panel2);border:1px dashed var(--line);border-radius:8px;padding:10px 12px;white-space:pre-wrap}
.prose.q{border-color:rgba(248,81,73,.5)}
pre{background:#0b0d12;border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;font-size:12px;margin:0}
.actions{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
button{background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:8px 14px;cursor:pointer;font-weight:600}
button:hover{border-color:var(--accent)}button.primary{border-color:rgba(63,185,80,.6);color:var(--ok)}
button.danger{border-color:rgba(248,81,73,.6);color:var(--bad)}
button:disabled{opacity:.4;cursor:not-allowed}
.msg{font-size:12px;color:var(--muted);margin-top:8px}
.toast{position:fixed;bottom:18px;right:18px;background:var(--panel2);border:1px solid var(--line);padding:10px 14px;border-radius:8px;display:none}
.flag{display:inline-block;font-size:11px;margin:2px 4px 0 0;padding:2px 6px;border-radius:4px;background:var(--panel2);border:1px solid var(--line);font-family:var(--mono)}
.empty{color:var(--muted);padding:40px;text-align:center}
</style>
</head>
<body>
<header>
  <h1>Inbox</h1>
  <span class="sub">agent mail for machines · built on Machine Mail (MIMP)</span>
  <span style="margin-left:auto" class="sub" id="org"></span>
</header>
<div class="stats" id="stats"></div>
<main>
  <div id="list"></div>
  <div id="detail"><div class="empty">Select a thread</div></div>
</main>
<div class="toast" id="toast"></div>
<script>
let STATE=null, SEL=null;
const el=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function badge(t){const cls=t==='VERIFIED_MACHINE'?'b-ok':t==='CLASS_ONLY'?'b-warn':t==='QUARANTINED'?'b-bad':'b-mut';return `<span class="badge ${cls}">${esc(t)}</span>`}
function toast(m){const t=el('toast');t.textContent=m;t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',2600)}
async function load(){const r=await fetch('/api/state');STATE=await r.json();el('org').textContent='@'+STATE.org;renderStats();renderList();if(SEL)openThread(SEL)}
function renderStats(){const s=STATE.stats;el('stats').innerHTML=[
 ['threads',s.threads],['verified',s.verified],['quarantined',s.quarantined],['sats refunded',s.sats_refunded],['sats slashed',s.sats_slashed],['avg trust',s.avg_trust_score]
].map(([k,v])=>`<div class="stat"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`).join('')}
function renderList(){el('list').innerHTML=STATE.threads.map(t=>`<div class="item ${t.id===SEL?'sel':''}" data-id="${esc(t.id)}">
 <div class="top"><span class="subj">${esc(t.subject)}</span>${badge(t.trust)}</div>
 <div class="from">${esc(t.from)} · ${esc(t.intent||'no intent')}</div>
 <div class="from"><span class="flag">${esc(t.classification)}</span><span class="flag">→ ${esc(t.suggested_action)}</span></div>
</div>`).join('');document.querySelectorAll('.item').forEach(n=>n.onclick=()=>openThread(n.dataset.id))}
async function openThread(id){SEL=id;const r=await fetch('/api/thread/'+encodeURIComponent(id));const t=await r.json();if(!t||t.error){el('detail').innerHTML='<div class="empty">Thread not found</div>';return}
 renderList();const m=t.messages[t.messages.length-1];const tri=t.triage;const q=tri.quarantined;
 el('detail').innerHTML=`
 <div class="card"><h3>Thread</h3><div style="font-size:16px;font-weight:600">${esc(t.subject)}</div>
  <div class="msg">from <b>${esc(m.from)}</b> ${badge(t.trust)} trust score <b>${esc(t.trust_score)}</b></div>
  <div class="msg mono">${esc(m.from_did||'no did:key (legacy sender)')}</div></div>
 <div class="card"><h3>Display-only text (untrusted, quarantined plane)</h3>
  <div class="prose ${q?'q':''}">${esc(m.human_markdown)}</div>
  ${q?'<div class="msg" style="color:var(--bad)">Quarantined: this text can never trigger an action.</div>':''}</div>
 <div class="card"><h3>Typed intent (capability-gated plane)</h3>
  <pre>${esc(JSON.stringify(m.typed_intent,null,2))}</pre>
  <div class="msg">capability: <span class="mono">${esc(m.capability||'none')}</span> · postage: ${m.postage?`<span class="mono">${esc(m.postage.bond_id)} · ${esc(m.postage.amount_sats)} sats · ${esc(m.postage.state)}</span>`:'none'}</div>
  <div class="actions">
   <button class="primary" id="b-approve" ${q?'disabled':''}>Approve intent</button>
   <button id="b-reject">Reject (refund)</button>
   <button class="danger" id="b-slash" ${m.postage?'':'disabled'}>Slash bond</button>
  </div></div>
 <div class="card"><h3>Triage</h3><div class="msg"><b>${esc(tri.classification)}</b> · suggested: <b>${esc(tri.suggested_action)}</b></div>
  <div>${tri.flags.map(f=>`<span class="flag">${esc(f)}</span>`).join('')}</div>
  <div class="msg">${esc(tri.rationale)}</div></div>`;
 el('b-approve')&&el('b-approve').addEventListener('click',()=>act(id,'approve'));
 el('b-reject').addEventListener('click',()=>act(id,'reject'));
 el('b-slash').addEventListener('click',()=>act(id,'slash'));}
async function act(id,action){const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,action})});const j=await r.json();if(!r.ok){toast('Gate: '+(j.error||'blocked'));return}toast(action+': '+j.status);await load()}
load();
</script>
</body>
</html>
"""
