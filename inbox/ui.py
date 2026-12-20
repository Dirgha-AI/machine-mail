"""Single-page Gmail-style web UI for Dirgha Inbox.

Polished monochrome (Apple / Gemini-like) design. Design tokens are inspired by
Mail-0/Zero (MIT, https://github.com/Mail-0/Zero, apps/mail/app/globals.css);
all layout, CSS and icons here are original and dependency-free.
"""

WEB_UI = r"""<!doctype html>
<!-- Design tokens inspired by Mail-0/Zero (MIT, github.com/Mail-0/Zero). Original layout, CSS and icons. -->
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Dirgha Mail — Inbox</title>
<link rel="manifest" href="/manifest.webmanifest"/>
<meta name="theme-color" content="#0a0a0b"/>
<meta name="application-name" content="Dirgha Mail"/>
<meta name="apple-mobile-web-app-capable" content="yes"/>
<meta name="apple-mobile-web-app-title" content="Dirgha Mail"/>
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"/>
<link rel="apple-touch-icon" href="/icon-192.png"/>
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png"/>
<style>
:root{
  --bg:#0a0a0b;--bg-elev:#0f0f11;--surface:#141416;--surface-2:#1a1a1d;--surface-3:#202024;
  --border:rgba(255,255,255,.07);--border-strong:rgba(255,255,255,.13);
  --text:#f5f5f7;--text-2:#b6b6c0;--text-3:#8f8f9a;
  --accent:#f5f5f7;
  --radius:12px;--radius-sm:8px;
  --font:-apple-system,BlinkMacSystemFont,"SF Pro Text","Inter","Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;
  --mono:"SF Mono","JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
html[data-theme="light"] .b-ok{background:rgba(0,0,0,.07);color:var(--text)}
html[data-theme="light"] .b-warn{background:rgba(0,0,0,.04);color:var(--text-2)}
html[data-theme="light"] .b-bad{background:transparent;color:var(--text-2)}
html[data-theme="light"] .b-mut{background:rgba(0,0,0,.03);color:var(--text-3)}
html[data-theme="light"]{
  --bg:#f7f7f8;--bg-elev:#f0f0f2;--surface:#ffffff;--surface-2:#f4f4f6;--surface-3:#ebebee;
  --border:rgba(0,0,0,.08);--border-strong:rgba(0,0,0,.16);
  --text:#1d1d1f;--text-2:#424247;--text-3:#6e6e73;
  --accent:#1d1d1f;
}
@media (prefers-reduced-motion: reduce){*{transition:none!important;animation:none!important}}
*{box-sizing:border-box}
:focus-visible{outline:2px solid var(--text);outline-offset:2px;border-radius:6px}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font:13.5px/1.45 var(--font);-webkit-font-smoothing:antialiased;overflow:hidden}
button,input,textarea,select{font:inherit;color:inherit}
svg{display:block;flex:none}

/* top bar */
.topbar{display:flex;align-items:center;gap:14px;height:56px;padding:0 16px;background:rgba(15,15,17,.85);backdrop-filter:blur(18px);border-bottom:1px solid var(--border);position:relative;z-index:5}
.hamburger{display:flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:8px;color:var(--text-2);cursor:pointer;border:0;background:transparent}
.hamburger:hover{background:rgba(255,255,255,.06);color:var(--text)}
.brand{display:flex;align-items:center;gap:9px;font-size:15px;font-weight:600;letter-spacing:-.01em;white-space:nowrap}
.brand .mark{display:flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:8px;background:linear-gradient(180deg,#2a2a2e,#1c1c1f);border:1px solid var(--border-strong);border:1px solid var(--border-strong);color:var(--text)}
.search{flex:1;max-width:620px;margin:0 auto;display:flex;align-items:center;gap:9px;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:7px 12px;color:var(--text-3);transition:border-color .15s,background .15s}
.search:focus-within{border-color:var(--border-strong);border-color:var(--border-strong);background:var(--surface-2);color:var(--text-2)}
.search input{flex:1;background:transparent;border:0;outline:none;color:var(--text);font-size:13px}
.search input::placeholder{color:var(--text-3)}
.topright{display:flex;align-items:center;gap:8px;margin-left:auto}
.chip{font-size:11.5px;padding:4px 9px;border-radius:999px;background:rgba(255,255,255,.05);border:1px solid var(--border);color:var(--text-2);white-space:nowrap}
.chip b{color:var(--text);font-weight:600}
.me{width:30px;height:30px;border-radius:50%;background:linear-gradient(180deg,#2a2a2e,#1c1c1f);border:1px solid var(--border-strong);display:flex;align-items:center;justify-content:center;font-weight:600;font-size:11px;color:var(--text-2);margin-left:4px}

/* layout */
.layout{display:flex;height:calc(100vh - 56px)}
.sidebar{width:236px;flex:0 0 236px;border-right:1px solid var(--border);background:var(--bg-elev);padding:12px 10px;overflow:auto;display:flex;flex-direction:column;gap:1px}
.sidebar.collapsed{display:none}
.compose{display:flex;align-items:center;justify-content:center;gap:8px;background:#f5f5f7;color:#0a0a0b;border:0;border-radius:10px;padding:10px 14px;margin:0 2px 14px;font-weight:600;font-size:13px;cursor:pointer;transition:transform .08s,background .15s}
.compose:hover{background:#ffffff}
.compose:active{transform:scale(.99)}
.nav{display:flex;align-items:center;gap:10px;padding:7px 10px;border-radius:8px;cursor:pointer;color:var(--text-2);font-size:13px;user-select:none;transition:background .12s,color .12s}
.nav:hover{background:rgba(255,255,255,.05);color:var(--text)}
.nav.sel{background:rgba(255,255,255,.09);color:var(--text);font-weight:600}
.nav .count{margin-left:auto;font-size:11.5px;color:var(--text-3);font-variant-numeric:tabular-nums}
.nav.sel .count{color:var(--text-2)}
.side-title{font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--text-3);padding:16px 10px 6px;font-weight:600}
.avrow{display:flex;align-items:center;gap:8px;padding:5px 10px;font-size:12.5px;color:var(--text-3);border-radius:6px}
.avrow b{color:var(--text-2);font-weight:500}
.avdot{width:7px;height:7px;border-radius:50%;display:inline-block;background:var(--text-3)}
.avrow .n{margin-left:auto;font-size:11px;color:var(--text-3)}

/* list column */
.listcol{width:404px;flex:0 0 404px;border-right:1px solid var(--border);display:flex;flex-direction:column;min-height:0;background:var(--bg)}
.listhead{padding:9px 12px;border-bottom:1px solid var(--border);display:flex;gap:8px;flex-wrap:nowrap;align-items:center;overflow-x:auto}
#tabs{display:flex;gap:6px;flex-wrap:nowrap}
.row .chk{width:14px;height:14px;accent-color:#f5f5f7;margin-top:9px;cursor:pointer;flex:none}
.bulkbar{display:none;align-items:center;gap:6px;padding:6px 12px;border-bottom:1px solid var(--border);background:var(--surface);font-size:12px;color:var(--text-2)}
.bulkbar.on{display:flex}
.bulkbar button{padding:4px 10px;font-size:11.5px}
.tab{font-size:11.5px;padding:4px 10px;border-radius:999px;border:1px solid transparent;cursor:pointer;color:var(--text-2);transition:background .12s,color .12s}
.tab:hover{color:var(--text-2);background:rgba(255,255,255,.04)}
.tab.sel{background:rgba(255,255,255,.09);color:var(--text);border-color:var(--border)}
#list{overflow:auto;flex:1}
.row{display:flex;align-items:flex-start;gap:10px;padding:11px 12px 11px 10px;border-bottom:1px solid var(--border);cursor:pointer;position:relative;transition:background .12s}
.row:hover{background:rgba(255,255,255,.025)}
.row.sel{background:rgba(255,255,255,.065)}
.row.sel::before{content:"";position:absolute;left:0;top:10px;bottom:10px;width:2px;border-radius:2px;background:var(--text)}
.row .star{color:var(--text-3);opacity:.55;padding-top:2px;cursor:pointer;transition:color .12s,opacity .12s}
.row .star:hover{opacity:1;color:var(--text-2)}
.row .star.on{color:var(--text);opacity:1}
.avatar{width:32px;height:32px;flex:0 0 32px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:600;color:var(--text-2);background:linear-gradient(180deg,#26262a,#1b1b1e);border:1px solid var(--border);letter-spacing:.02em}
.rowmain{flex:1;min-width:0}
.rowline1{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.sender{font-size:13px;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:220px}
.row.unread .sender{color:var(--text);font-weight:600}
.time{font-size:11px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums}
.subj{font-size:13px;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.row.unread .subj{color:var(--text);font-weight:600}
.snip{font-size:12px;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.rowflags{margin-top:6px;display:flex;gap:4px;flex-wrap:wrap;align-items:center}
.badge{font-size:10px;font-weight:600;padding:2px 7px;border-radius:999px;letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;background:rgba(255,255,255,.06);color:var(--text-2)}
.b-ok{background:rgba(255,255,255,.10);color:var(--text)}
.b-warn{background:rgba(255,255,255,.05);color:var(--text-2)}
.b-bad{background:transparent;color:var(--text-2);box-shadow:inset 0 0 0 1px var(--border-strong)}
.b-acc{background:rgba(255,255,255,.07);color:var(--text-2)}
.b-mut{background:rgba(255,255,255,.05);color:var(--text-2)}
.badge .ico{font-variant-emoji:text;margin-right:1px}
.splitview{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:10px}
.keybox{border:1px solid var(--border);border-radius:10px;padding:10px 12px;background:var(--bg-elev);min-width:0}
.keybox.old{box-shadow:inset 3px 0 0 var(--border-strong)}
.keybox.new{box-shadow:inset 3px 0 0 var(--text-2)}
.keybox h4{margin:0 0 4px;font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;color:var(--text-3);font-weight:600}
.keybox .fp{font-family:var(--mono);font-size:11.5px;word-break:break-all;color:var(--text-2)}
.keybox .who{font-size:12px;color:var(--text);margin-bottom:4px}
.vactions{display:flex;gap:8px;margin-top:10px;flex-wrap:wrap}
@media (max-width: 720px){.splitview{grid-template-columns:1fr}}
.flag{display:inline-block;font-size:10.5px;padding:2px 7px;border-radius:6px;background:rgba(255,255,255,.05);border:1px solid var(--border);color:var(--text-2);font-family:var(--mono)}

/* reading pane */
.pane{flex:1;overflow:auto;background:var(--bg)}
.pane-inner{max-width:860px;margin:0 auto;padding:16px 26px 48px}
.ptool{display:flex;align-items:center;gap:6px;padding-bottom:12px;margin-bottom:18px;border-bottom:1px solid var(--border);flex-wrap:wrap}
.iconbtn{display:inline-flex;align-items:center;gap:6px;background:transparent;border:1px solid transparent;border-radius:8px;padding:6px 10px;cursor:pointer;color:var(--text-2);font-size:12.5px;transition:background .12s,color .12s,border-color .12s}
.iconbtn:hover{background:rgba(255,255,255,.06);color:var(--text)}
.iconbtn:disabled{opacity:.35;cursor:not-allowed}
.psubject{font-size:22px;font-weight:600;letter-spacing:-.02em;line-height:1.25;margin:2px 0 16px;color:var(--text)}
.senderline{display:flex;gap:11px;align-items:center;margin-bottom:20px}
.senderline .avatar{width:36px;height:36px;flex-basis:36px;font-size:12px}
.senderline .who{font-size:13.5px;font-weight:600;color:var(--text)}
.senderline .meta{font-size:11.5px;color:var(--text-3);margin-top:2px}
.senderline .time{margin-left:auto;align-self:flex-start;padding-top:2px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:16px 18px;margin-bottom:12px}
.card h3{margin:0 0 10px;font-size:10.5px;font-weight:600;color:var(--text-3);text-transform:uppercase;letter-spacing:.08em}
.mono{font-family:var(--mono);font-size:11.5px;word-break:break-all;color:var(--text-2)}
.prose{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;padding:12px 14px;white-space:pre-wrap;color:var(--text);font-size:13.5px;line-height:1.55}
.prose.q{border-color:var(--border-strong);background:var(--surface-2)}
pre{background:var(--bg-elev);border:1px solid var(--border);border-radius:10px;padding:12px 14px;overflow:auto;font-size:12px;margin:0;font-family:var(--mono);color:#d4d4d8;line-height:1.5}
.actions{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;align-items:center}
button{background:rgba(255,255,255,.06);color:var(--text);border:1px solid var(--border-strong);border-radius:8px;padding:7px 14px;cursor:pointer;font-weight:500;font-size:12.5px;transition:background .12s,border-color .12s,transform .08s}
button:hover{background:rgba(255,255,255,.1)}
button:active{transform:scale(.99)}
button.primary{background:#f5f5f7;color:#0a0a0b;border-color:transparent;font-weight:600}
button.primary:hover{background:#ffffff}
button.danger{background:transparent;border-color:var(--border-strong);color:var(--text-2)}
button.danger:hover{background:rgba(255,255,255,.06);color:var(--text)}
button:disabled{opacity:.35;cursor:not-allowed;transform:none}
select{background:var(--surface-2);border:1px solid var(--border-strong);border-radius:8px;padding:7px 10px;color:var(--text);font-size:12.5px;outline:none}
.msg{font-size:12px;color:var(--text-2);margin-top:8px;line-height:1.5}
.empty{color:var(--text-3);padding:72px 24px;text-align:center;font-size:13px}
.toast{position:fixed;bottom:22px;right:22px;background:#1f1f23;border:1px solid var(--border-strong);padding:10px 14px;border-radius:10px;font-size:12.5px;color:var(--text);box-shadow:0 12px 32px rgba(0,0,0,.5);display:none;z-index:30}
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.55);backdrop-filter:blur(4px);display:none;align-items:flex-end;justify-content:flex-end;z-index:20}
.overlay.open{display:flex}
.composer{width:min(560px,94vw);background:var(--surface);border:1px solid var(--border-strong);border-radius:14px 14px 0 0;margin:0 26px 0 0;box-shadow:0 24px 64px rgba(0,0,0,.6);overflow:hidden}
.composer header{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;border-bottom:1px solid var(--border);font-weight:600;font-size:13px;background:var(--surface-2)}
.composer .fields{padding:4px 16px}
.composer input,.composer textarea{width:100%;background:transparent;border:0;border-bottom:1px solid var(--border);color:var(--text);padding:11px 2px;outline:none;resize:vertical;font-size:13.5px}
.composer input::placeholder,.composer textarea::placeholder{color:var(--text-3)}
.composer textarea{min-height:150px;border-bottom:0;line-height:1.55}
.composer .cfoot{display:flex;gap:8px;padding:12px 16px;border-top:1px solid var(--border)}
footer{padding:5px 16px;border-top:1px solid var(--border);color:var(--text-3);font-size:11px;display:flex;gap:12px;flex-wrap:wrap;background:var(--bg-elev)}
.themebtn{display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:8px;background:transparent;border:1px solid transparent;color:var(--text-2);cursor:pointer}
.themebtn:hover{background:rgba(255,255,255,.06);color:var(--text)}
.sideform{padding:8px 10px;display:flex;flex-direction:column;gap:6px;font-size:12px;color:var(--text-3)}
.sideform input,.sideform select{width:100%;background:var(--surface-2);border:1px solid var(--border);border-radius:7px;padding:5px 8px;font-size:12px;color:var(--text)}
.sideform button{padding:6px 10px;font-size:12px}
.toast button{padding:3px 9px;font-size:11.5px;margin-left:8px}
@media (max-width: 980px){
  .sidebar{position:fixed;left:0;top:56px;bottom:0;z-index:15;box-shadow:0 0 40px rgba(0,0,0,.5)}
  .sidebar.collapsed{display:none}
  .listcol{width:100%;flex:1 1 auto}
  .pane{display:none}
  .layout.thread-open .listcol{display:none}
  .layout.thread-open .pane{display:block;flex:1}
  .search{max-width:none}
  .chip{display:none}
}
kbd{font-family:var(--mono);font-size:10px;border:1px solid var(--border-strong);border-radius:4px;padding:1px 5px;background:var(--surface-2);color:var(--text-2)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:999px;border:3px solid transparent;background-clip:content-box}::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.18);border:3px solid transparent;background-clip:content-box}
</style>
</head>
<body>
<div class="topbar">
  <button class="hamburger" id="burger" title="Toggle sidebar" aria-label="Toggle sidebar"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button>
  <div class="brand"><span class="mark"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3.5 7l8.5 6 8.5-6"/></svg></span>Dirgha Mail</div>
  <div class="search"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><input id="q" placeholder="Search mail" aria-label="Search"/></div>
  <div class="topright">
    <span class="chip">verified <b id="c-verified">0</b></span>
    <span class="chip">quarantined <b id="c-quar">0</b></span>
    <span class="chip">sats slashed <b id="c-slash">0</b></span>
    <button class="themebtn" id="themebtn" title="Toggle light / dark" aria-label="Toggle theme"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="4.5"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5 5l1.4 1.4M17.6 17.6L19 19M19 5l-1.4 1.4M6.4 17.6L5 19"/></svg></button>
    <div class="me" title="operator@acme.mimp">OP</div>
  </div>
</div>
<div class="layout" id="layout">
  <aside class="sidebar" id="sidebar">
    <button class="compose" id="btn-compose"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>Compose</button>
    <div class="nav sel" data-f="inbox"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 13l2.5-7.5A2 2 0 0 1 7.4 4h9.2a2 2 0 0 1 1.9 1.5L21 13"/><path d="M3 13v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4h-5.5a2.5 2.5 0 0 1-5 0H3z"/></svg>Inbox<span class="count" id="n-inbox"></span></div>
    <div class="nav" data-f="priority"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v18"/><path d="M7 8l5-5 5 5"/></svg>Priority<span class="count" id="n-priority"></span></div>
    <div class="nav" data-f="starred"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9 6.8 19.6l1-5.8L3.5 9.7l5.9-.9z"/></svg>Starred<span class="count" id="n-starred"></span></div>
    <div class="nav" data-f="needs_review"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21V4"/><path d="M5 4h13l-3 4.5L18 13H5"/></svg>Needs review<span class="count" id="n-review"></span></div>
    <div class="nav" data-f="quarantined"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/><path d="M12 8v5"/><circle cx="12" cy="16.2" r=".6" fill="currentColor"/></svg>Quarantined<span class="count" id="n-quar"></span></div>
    <div class="nav" data-f="sent"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M21 3L10.5 13.5"/><path d="M21 3l-6.5 18-4-8-8-4z"/></svg>Sent<span class="count" id="n-sent"></span></div>
    <div class="nav" data-f="archive"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>Archive<span class="count" id="n-archive"></span></div>
    <div class="nav" data-f="trash"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12"/></svg>Trash<span class="count" id="n-trash"></span></div>
    <div class="side-title">Avatars</div>
    <div id="avatars"></div>
    <div class="side-title">Paid inbox</div>
    <div class="sideform" aria-label="Paid inbox policy">
      <label>Reserve (sats)<input id="pol-price" type="number" min="0" value="100"/></label>
      <label><input id="pol-auction" type="checkbox" checked style="width:auto"/> Auction</label>
      <label>Slots<input id="pol-slots" type="number" min="1" value="3"/></label>
      <button id="pol-save">Save policy</button>
    </div>
  </aside>
  <section class="listcol">
    <div class="listhead"><input type="checkbox" id="chk-all" title="Select all" style="accent-color:#f5f5f7"/><div id="tabs" style="display:flex;gap:6px;flex-wrap:wrap"></div></div>
    <div class="bulkbar" id="bulkbar"><span id="bulkcount"></span><button id="bulk-approve">Approve</button><button id="bulk-archive">Archive</button><button id="bulk-trash">Trash</button><button id="bulk-star">Star</button><button id="bulk-clear">Clear</button></div>
    <div id="list"></div>
  </section>
  <section class="pane" id="pane"><div class="pane-inner"><div class="empty">Select a conversation<br><span style="font-size:12px">j / k move · c compose · a approve · r reject · s slash · e trash</span></div></div></section>
</div>
<footer id="legend"></footer>
<div class="overlay" id="compose-ov"><div class="composer" role="dialog" aria-modal="true" aria-label="Compose message"><header><span>New message</span><span id="c-close" style="cursor:pointer;color:var(--text-3)" role="button" aria-label="Close">✕</span></header>
<div class="fields"><input id="c-to" placeholder="Recipients (e.g. cnc-01@acme.mimp)"/><input id="c-subj" placeholder="Subject"/><textarea id="c-body" placeholder="Write a message…"></textarea>
<div style="display:flex;align-items:center;gap:10px;padding:8px 0;border-top:1px solid var(--border)"><label style="font-size:12px;color:var(--text-3);cursor:pointer">Attach files<input id="c-files" type="file" multiple style="display:none"/></label><div id="c-atts" style="display:flex;gap:6px;flex-wrap:wrap"></div></div></div>
<div class="cfoot"><button class="primary" id="c-send">Send</button><button id="c-cancel">Discard</button></div></div></div>
<div class="toast" id="toast"></div>
<script>
let STATE=null, SEL=null, FOLDER='inbox', QUERY='', REPLY_THREAD=null, PENDING_ATTS=[], SELECTED=new Set();
(function(){try{const t=localStorage.getItem('inbox-theme');if(t)document.documentElement.dataset.theme=t}catch(e){}})();
const el=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function initials(s){const n=String(s||'?').split('@')[0].replace(/[^a-z0-9]+/gi,' ').trim().split(/\s+/);return ((n[0]||'?')[0]+(n[1]?n[1][0]:'')).toUpperCase()}
function av(s,size){const z=size||32;return `<div class="avatar" style="width:${z}px;height:${z}px;flex-basis:${z}px;font-size:${Math.round(z*0.34)}px">${esc(initials(s))}</div>`}
function badge(t){const cls=t==='VERIFIED_MACHINE'?'b-ok':t==='CLASS_ONLY'?'b-warn':t==='QUARANTINED'?'b-bad':'b-mut';return `<span class="badge ${cls}">${esc(t.replace(/_/g,' '))}</span>`}
function stateBadge(s){const cls=s==='completed'?'b-ok':s==='failed'?'b-bad':s==='input-required'?'b-warn':'b-mut';return `<span class="badge ${cls}">${esc(s.replace(/-/g,' '))}</span>`}
const VBADGE={verified:{w:'Verified',i:'✓',c:'b-ok'},failed:{w:'Failed',i:'✕',c:'b-bad'},unverified:{w:'Unverified',i:'?',c:'b-mut'},stale:{w:'Stale',i:'◷',c:'b-warn'}};
function vBadge(state,detail){const b=VBADGE[state]||VBADGE.unverified;return `<span class="badge ${b.c}" role="status" aria-label="${esc(b.w+': '+(detail||b.w))}" title="${esc(detail||b.w)}"><span class="ico" aria-hidden="true">${b.i}</span>${esc(b.w)}</span>`}
function quarantineHtml(p){if(!p)return '';return `<div class="msg" style="margin-top:8px">${esc(p.reason_text)}</div>
 <div class="splitview" role="group" aria-label="Key change split view">
  <div class="keybox old"><h4>Old key (pinned)</h4><div class="who">${esc(p.old.label||p.address||'unknown')}</div><div class="fp">${esc(p.old.short||'(none)')}</div>${p.old.key?`<div class="fp" style="margin-top:4px">${esc(p.old.key.slice(0,64))}</div>`:''}</div>
  <div class="keybox new"><h4>New key (presented)</h4><div class="who">${esc(p.new.label||p.address||'unknown')}</div><div class="fp">${esc(p.new.short||'(none)')}</div>${p.new.key?`<div class="fp" style="margin-top:4px">${esc(p.new.key.slice(0,64))}</div>`:''}</div>
 </div>
 <div class="vactions"><button id="b-keep">Keep old key</button><button class="primary" id="b-accept">Accept new key</button></div>`}
function toast(m){const t=el('toast');t.textContent=m;t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',2400)}
function fmtTime(ts){if(!ts)return '';const d=new Date(ts*1000);const now=new Date();return d.toDateString()===now.toDateString()?d.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString([], {month:'short',day:'numeric'})}
const I={star:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9 6.8 19.6l1-5.8L3.5 9.7l5.9-.9z"/></svg>',starf:'<svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9 6.8 19.6l1-5.8L3.5 9.7l5.9-.9z"/></svg>',back:'<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M19 12H5"/><path d="M11 6l-6 6 6 6"/></svg>',reply:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M9 14l-5-5 5-5"/><path d="M4 9h10a6 6 0 0 1 6 6v3"/></svg>',archive:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>',trash:'<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12"/></svg>'};
function inFolder(t){
  if(FOLDER==='trash')return t.deleted;
  if(t.deleted)return false;
  if(FOLDER==='sent')return t.folder==='sent';
  if(FOLDER==='archive')return t.archived;
  if(FOLDER==='priority')return t.priority;
  if(FOLDER==='starred')return t.starred;
  if(FOLDER==='needs_review')return t.task_state==='input-required';
  if(FOLDER==='quarantined')return t.quarantined||t.trust==='QUARANTINED';
  return t.folder!=='sent'&&!t.archived&&!t.priority;
}
function visibleThreads(){let ts=STATE.threads.filter(inFolder);if(QUERY){const q=QUERY.toLowerCase();ts=ts.filter(t=>(t.subject+' '+t.from+' '+t.intent+' '+t.snippet).toLowerCase().includes(q))}return ts}
async function load(){const r=await fetch('/api/state');STATE=await r.json();renderChrome();renderList();if(SEL)openThread(SEL);else{const ts=visibleThreads();if(ts.length)openThread(ts[0].id);else el('pane').innerHTML='<div class="pane-inner"><div class="empty">Nothing here.</div></div>'}}
function renderChrome(){const s=STATE.stats;const ts=STATE.threads;
 el('c-verified').textContent=s.verified;el('c-quar').textContent=s.quarantined;el('c-slash').textContent=s.sats_slashed;
 el('n-inbox').textContent=ts.filter(t=>!t.deleted&&t.folder!=='sent'&&!t.archived&&!t.priority).length;
 el('n-priority').textContent=ts.filter(t=>!t.deleted&&t.priority).length;
 el('n-archive').textContent=ts.filter(t=>!t.deleted&&t.archived).length;
 el('n-starred').textContent=ts.filter(t=>t.starred&&!t.deleted).length;
 el('n-review').textContent=ts.filter(t=>!t.deleted&&t.task_state==='input-required').length;
 el('n-quar').textContent=ts.filter(t=>!t.deleted&&(t.quarantined||t.trust==='QUARANTINED')).length;
 el('n-sent').textContent=ts.filter(t=>t.folder==='sent'&&!t.deleted).length;
 el('n-trash').textContent=ts.filter(t=>t.deleted).length;
 el('avatars').innerHTML=(STATE.avatars||[]).map(a=>`<div class="avrow" title="${esc(a.instructions)}"><span class="avdot"></span><b>${esc(a.name)}</b> · ${esc(a.role)}${a.threads_assigned?`<span class="n">${a.threads_assigned}</span>`:''}</div>`).join('');
 const pp=STATE.price_policy||{};if(document.activeElement!==el('pol-price'))el('pol-price').value=pp.base_price_sats??100;el('pol-auction').checked=!!pp.auction;if(document.activeElement!==el('pol-slots'))el('pol-slots').value=pp.slots??3;
 const tabs=[['inbox','Inbox'],['priority','Priority'],['needs_review','Needs review'],['quarantined','Quarantined'],['starred','Starred'],['sent','Sent'],['archive','Archive'],['trash','Trash']];
 el('tabs').innerHTML=tabs.map(([f,l])=>`<span class="tab ${FOLDER===f?'sel':''}" data-f="${f}">${l}</span>`).join('');
 document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{FOLDER=t.dataset.f;syncNav();renderChrome();renderList()});
}
function syncNav(){document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('sel',n.dataset.f===FOLDER))}
function renderList(){const ts=visibleThreads();el('list').innerHTML=ts.length?ts.map(t=>`
 <div class="row ${t.id===SEL?'sel':''} ${t.task_state==='input-required'?'unread':''}" data-id="${esc(t.id)}">
  <input type="checkbox" class="chk" data-chk="${esc(t.id)}" ${SELECTED.has(t.id)?'checked':''} title="Select"/>
  <span class="star ${t.starred?'on':''}" data-star="${esc(t.id)}" title="Star">${t.starred?I.starf:I.star}</span>
  ${av(t.from)}
  <div class="rowmain">
   <div class="rowline1"><span class="sender">${esc(t.from.split('@')[0])}</span><span class="time">${fmtTime(t.created_at)}</span></div>
   <div class="subj">${esc(t.subject)}</div>
   <div class="snip">${esc(t.snippet||t.intent||'')}</div>
   <div class="rowflags">${badge(t.trust)}${stateBadge(t.task_state)}${(t.labels||[]).map(l=>`<span class="flag">${esc(l)}</span>`).join('')}${t.assignee?`<span class="flag">@${esc(t.assignee)}</span>`:''}</div>
  </div>
 </div>`).join(''):'<div class="empty">No conversations in this view.</div>';
 document.querySelectorAll('.row').forEach(n=>n.onclick=e=>{if(e.target.closest('[data-star]')||e.target.classList.contains('chk'))return;openThread(n.dataset.id)});
 document.querySelectorAll('[data-star]').forEach(s=>s.onclick=async e=>{e.stopPropagation();const id=s.dataset.star;const cur=STATE.threads.find(t=>t.id===id);await fetch('/api/star',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,starred:!(cur&&cur.starred)})});await load()});
 document.querySelectorAll('[data-chk]').forEach(c=>c.onchange=e=>{const id=c.dataset.chk;if(c.checked)SELECTED.add(id);else SELECTED.delete(id);renderBulk()});
 const vis=visibleThreads().map(t=>t.id);el('chk-all').checked=vis.length>0&&vis.every(id=>SELECTED.has(id));renderBulk();
}
function renderBulk(){const n=SELECTED.size;el('bulkbar').classList.toggle('on',n>0);el('bulkcount').textContent=n+' selected'}
async function bulk(action){if(!SELECTED.size)return;const ids=[...SELECTED];const r=await fetch('/api/bulk',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_ids:ids,action})});const j=await r.json();if(!r.ok){toast('Bulk · '+(j.error||'error'));return}toast(action+' · '+j.applied+' applied, '+j.failed+' failed');SELECTED.clear();await load()}
el('chk-all').onchange=e=>{const vis=visibleThreads().map(t=>t.id);if(e.target.checked)vis.forEach(id=>SELECTED.add(id));else vis.forEach(id=>SELECTED.delete(id));renderList()};
el('bulk-approve').onclick=()=>bulk('approve');el('bulk-archive').onclick=()=>bulk('archive');el('bulk-trash').onclick=()=>bulk('trash');el('bulk-star').onclick=()=>bulk('star');el('bulk-clear').onclick=()=>{SELECTED.clear();renderList()};
function avatarOptions(sel){const av=STATE.avatars||[];return `<option value="">Unassigned</option>`+av.map(a=>`<option value="${esc(a.id)}" ${a.id===sel?'selected':''}>${esc(a.name)} · ${esc(a.role)}</option>`).join('')}
function swarmHtml(sw){if(!sw||!sw.legs)return '<div class="msg">No swarm run yet.</div>';return `<div class="msg">status <b style="color:var(--text-2)">${esc(sw.status)}</b> · policy says <b style="color:var(--text-2)">${esc(sw.policy_action)}</b></div>`+sw.legs.map(l=>`<div class="msg" style="margin-top:8px;border-left:2px solid var(--border-strong);padding-left:10px"><b style="color:var(--text-2)">${esc(l.avatar_name)}</b> → <b style="color:var(--text-2)">${esc(l.action)}</b> · score ${esc(l.score)} ${l.promoted?'<span class="badge b-ok">promoted</span>':''}<br>${esc(l.rationale)}</div>`).join('')}
async function openThread(id){SEL=id;document.getElementById('layout').classList.add('thread-open');const r=await fetch('/api/thread/'+encodeURIComponent(id));const t=await r.json();if(!t||t.error){el('pane').innerHTML='<div class="pane-inner"><div class="empty">Conversation not found</div></div>';return}
 renderList();const m=t.messages[t.messages.length-1];const tri=t.triage;const q=tri.quarantined;const fenced=m.fenced_markdown||m.human_markdown;
 const cur=STATE.threads.find(x=>x.id===id)||{};
 const v=t.verification||{};
 const vcard=v.badge?`<div class="card"><h3>Sender verification</h3><div class="msg" style="margin-top:0">${vBadge(v.badge.state,v.badge.detail)} ${esc(v.badge.detail||v.badge.description||'')}</div>${quarantineHtml(v.pending)}</div>`:'';
 const msgs=t.messages.map((mm,idx)=>{const last=idx===t.messages.length-1;const atts=(mm.attachments||[]).length?`<div class="msg">${mm.attachments.map(a=>`<a href="/api/attach/${esc(a.hash)}" style="color:var(--text-2);text-decoration:underline">${esc(a.filename)}</a> <span>(${esc(a.size)} B)</span>`).join(' · ')}</div>`:'';return `<div class="card"><h3>${last?'Latest message':'Earlier message'} ${idx+1} / ${t.messages.length} · display-only plane</h3>
  <div class="msg" style="margin-top:0"><b style="color:var(--text-2)">${esc(mm.from)}</b> ${badge(mm.trust)} · ${fmtTime(mm.created_at)}</div>
  <div class="prose ${last&&q?'q':''}" style="margin-top:8px">${esc(mm.fenced_markdown||mm.human_markdown||'')}</div>
  ${last&&q?'<div class="msg" style="color:var(--text-2)">Quarantined · this text can never trigger an action.</div>':''}
  ${atts}</div>`}).join('');
 el('pane').innerHTML=`<div class="pane-inner">
 <div class="ptool">
  <button class="iconbtn" id="b-back" title="Back">${I.back}</button>
  <button class="iconbtn" id="b-reply">${I.reply} Reply</button>
  <button class="iconbtn" id="b-star">${cur.starred?I.starf:I.star} ${cur.starred?'Starred':'Star'}</button>
  <button class="iconbtn" id="b-archive">${I.archive} ${cur.archived?'Unarchive':'Archive'}</button>
  <button class="iconbtn" id="b-trash">${I.trash} ${cur.deleted?'Restore':'Trash'}</button>
  <select id="label-sel" title="Label" style="margin-left:auto">${['','finance','ops','security','energy'].map(l=>`<option value="${l}" ${((cur.labels||[])[0]||'')===l?'selected':''}>${l?('Label: '+l):'No label'}</option>`).join('')}</select>
 </div>
 <div class="psubject">${esc(t.subject)}</div>
 <div class="senderline">${av(m.from,36)}<div><div class="who">${esc(m.from)} ${badge(t.trust)}</div><div class="meta mono">${esc(m.from_did||'no did:key · legacy sender')}</div></div><span class="time">${fmtTime(m.created_at)} · trust ${esc(t.trust_score)} · ${stateBadge(t.task_state)}</span></div>
 ${vcard}
 ${msgs}
 <div class="card"><h3>Typed intent · capability-gated plane</h3>
  <pre>${esc(JSON.stringify(m.typed_intent,null,2))}</pre>
  <div class="msg">capability <span class="mono">${esc(m.capability||'none')}</span> · postage ${m.postage?`<span class="mono">${esc(m.postage.bond_id)} · ${esc(m.postage.amount_sats)} sats · ${esc(m.postage.state)}</span>`:'none'}</div>
  <div class="actions">
   <button class="primary" id="b-approve" ${q?'disabled':''}>Approve intent</button>
   <button id="b-reject">Reject · refund</button>
   <button class="danger" id="b-slash" ${m.postage?'':'disabled'}>Slash bond</button>
  </div></div>
 <div class="card"><h3>Triage</h3><div class="msg" style="margin-top:0"><b style="color:var(--text-2)">${esc(tri.classification)}</b> · suggested <b style="color:var(--text-2)">${esc(tri.suggested_action)}</b></div>
  <div style="margin-top:8px">${tri.flags.map(f=>`<span class="flag">${esc(f)}</span>`).join('')}</div>
  <div class="msg">${esc(tri.rationale)}</div></div>
 <div class="card"><h3>Paid inbox · priority access</h3>
  <div class="msg" style="margin-top:0">Reserve <b style="color:var(--text-2)">${esc((STATE.price_policy||{}).base_price_sats||0)} sats</b> · ${((STATE.price_policy||{}).auction)?'auction · '+esc((STATE.price_policy||{}).slots)+' slots':'fixed price'} · refund on reply ${((STATE.price_policy||{}).refund_on_reply)?'on':'off'}</div>
  ${cur.priority?`<div class="msg" style="color:var(--text-2)">In priority inbox · ${esc(cur.bid_amount)} sats</div>`:`<div class="actions"><input id="bid-amt" type="number" min="1" value="${esc((STATE.price_policy||{}).base_price_sats||100)}" style="width:110px;background:var(--surface-2);border:1px solid var(--border-strong);border-radius:8px;padding:7px 10px;color:var(--text)"/><button class="primary" id="b-bid">Pay to prioritise</button><button id="b-close-auction">Close auction</button></div>`}</div>
 <div class="card"><h3>Avatars &amp; swarm</h3>
  <div class="actions" style="margin-top:0"><select id="assign-sel">${avatarOptions(t.assignee)}</select>
   <button id="b-assign">Assign</button>
   <button id="b-swarm" class="primary">Run swarm triage</button></div>
  <div id="swarm-out" style="margin-top:10px">${swarmHtml(t.swarm)}</div></div></div>`;
 el('b-back').onclick=()=>{document.getElementById('layout').classList.remove('thread-open')};
 el('b-reply').onclick=()=>{REPLY_THREAD=id;el('c-to').value=m.from;el('c-subj').value='Re: '+t.subject;el('c-body').value='';openCompose(true)};
 el('b-archive').onclick=async()=>{await fetch('/api/archive',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,archived:!(cur.archived)})});toast(cur.archived?'Unarchived':'Archived');SEL=null;await load()};
 el('label-sel').onchange=async()=>{await fetch('/api/label',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,label:el('label-sel').value})});toast('Label updated');await load()};
 el('b-star').onclick=async()=>{await fetch('/api/star',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,starred:!(cur.starred)})});await load()};
 el('b-trash').onclick=async()=>{await fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,deleted:!(cur.deleted)})});toast(cur.deleted?'Restored':'Moved to trash');SEL=null;await load()};
 el('b-bid')&&(el('b-bid').onclick=async()=>{const r=await fetch('/api/bid',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,sender:m.from,recipient:'operator@acme.mimp',amount_sats:parseInt(el('bid-amt').value||'0',10),rail:'ledger'})});const j=await r.json();if(!r.ok){toast('Bid · '+(j.error||'error'));return}toast('Bid '+j.state);await load()});
 el('b-close-auction')&&(el('b-close-auction').onclick=async()=>{const r=await fetch('/api/auction/close',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({recipient:'operator@acme.mimp'})});const j=await r.json();toast('Auction · '+((j.winners||[]).length)+' winners');await load()});
 el('b-assign').onclick=async()=>{const r=await fetch('/api/assign',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,avatar_id:el('assign-sel').value})});const j=await r.json();toast(j.ok?'Assigned':'Error');await load()};
 el('b-swarm').onclick=async()=>{const r=await fetch('/api/swarm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id})});const j=await r.json();el('swarm-out').innerHTML=swarmHtml(j);toast('Swarm: '+j.status)};
 el('b-approve')&&el('b-approve').addEventListener('click',()=>act(id,'approve'));
 el('b-reject').addEventListener('click',()=>act(id,'reject'));
 el('b-slash').addEventListener('click',()=>act(id,'slash'));
 const decide=async action=>{const r=await fetch('/api/verification/decide',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:v.address,action})});const j=await r.json();if(!r.ok){toast('Verification · '+(j.error||'error'));return}toast('Key change '+j.change.state);await load()};
 el('b-keep')&&(el('b-keep').onclick=()=>decide('keep'));
 el('b-accept')&&(el('b-accept').onclick=()=>decide('accept'));}
async function act(id,action){const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,action})});const j=await r.json();if(!r.ok){toast('Gate · '+(j.error||'blocked'));return}toast(action+' · '+j.status);await load()}
function move(d){const ts=visibleThreads();if(!ts.length)return;let i=ts.findIndex(t=>t.id===SEL);i=(i<0?0:i+d);if(i<0)i=0;if(i>=ts.length)i=ts.length-1;openThread(ts[i].id)}
document.querySelectorAll('.nav').forEach(n=>n.onclick=()=>{FOLDER=n.dataset.f;syncNav();renderChrome();renderList();const ts=visibleThreads();if(ts.length)openThread(ts[0].id)});
el('burger').onclick=()=>el('sidebar').classList.toggle('collapsed');
el('q').addEventListener('input',e=>{QUERY=e.target.value;renderList()});
function openCompose(isReply){if(!isReply)REPLY_THREAD=null;PENDING_ATTS=[];renderAtts();el('compose-ov').classList.add('open');el('c-to').focus()}
function closeCompose(){el('compose-ov').classList.remove('open');REPLY_THREAD=null;PENDING_ATTS=[];renderAtts()}
function renderAtts(){el('c-atts').innerHTML=PENDING_ATTS.map(a=>`<span class="flag">${esc(a.filename)} · ${esc(a.size)} B</span>`).join('')}
el('c-files').onchange=async e=>{for(const f of Array.from(e.target.files||[])){const b64=await new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(String(r.result).split(',')[1]||'');r.onerror=rej;r.readAsDataURL(f)});const r=await fetch('/api/attach',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:f.name,mime:f.type||'application/octet-stream',data_b64:b64})});const j=await r.json();if(r.ok){PENDING_ATTS.push(j);renderAtts()}else{toast('Attach · '+(j.error||'error'))}}e.target.value=''};
el('btn-compose').onclick=()=>{el('c-to').value='';el('c-subj').value='';el('c-body').value='';openCompose(false)};el('c-close').onclick=closeCompose;el('c-cancel').onclick=closeCompose;
el('c-send').onclick=async()=>{const replyTo=REPLY_THREAD;const atts=PENDING_ATTS.map(a=>a.hash);const r=await fetch('/api/compose',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({from:'operator@acme.mimp',to:el('c-to').value,subject:el('c-subj').value,body:el('c-body').value,reply_to_thread:replyTo,attachments:atts})});const j=await r.json();if(!r.ok){toast('Compose · '+(j.error||'error'));return}el('c-to').value='';el('c-subj').value='';el('c-body').value='';closeCompose();if(replyTo){await load();toast('Reply sent');return}const tid=(j.thread||{}).id;FOLDER='sent';syncNav();await load();undoToast('Message sent',tid)};
function undoToast(msg,tid){const t=el('toast');t.innerHTML=esc(msg)+' <button id="undo-btn">Undo</button>';t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',6000);el('undo-btn').onclick=async()=>{t.style.display='none';await fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:tid,deleted:true})});FOLDER='inbox';syncNav();await load();toast('Send undone')}}
el('themebtn').onclick=()=>{const cur=document.documentElement.dataset.theme==='light'?'':'light';document.documentElement.dataset.theme=cur;try{localStorage.setItem('inbox-theme',cur)}catch(e){}};
el('pol-save').onclick=async()=>{const r=await fetch('/api/price',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({recipient:'operator@acme.mimp',base_price_sats:parseInt(el('pol-price').value||'0',10),auction:el('pol-auction').checked,slots:parseInt(el('pol-slots').value||'1',10)})});const j=await r.json();toast(r.ok?'Policy saved':'Policy error');await load()};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&el('compose-ov').classList.contains('open'))closeCompose()});
document.addEventListener('keydown',e=>{if(e.target&&(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA'||e.target.tagName==='SELECT'))return;if(e.key==='/'){e.preventDefault();el('q').focus()}else if(e.key==='c'){openCompose()}else if(e.key==='j')move(1);else if(e.key==='k')move(-1);else if(e.key==='a'&&SEL){const b=el('b-approve');if(b&&!b.disabled)act(SEL,'approve')}else if(e.key==='r'&&SEL)act(SEL,'reject');else if(e.key==='s'&&SEL){const b=el('b-slash');if(b&&!b.disabled)act(SEL,'slash')}else if(e.key==='e'&&SEL){fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:SEL,deleted:true})}).then(()=>{SEL=null;load()})}});
fetch('/api/taxonomy').then(r=>r.json()).then(tx=>{el('legend').innerHTML='<span><b style="color:var(--text-2)">Trust</b> '+Object.keys(tx.trust_levels).map(k=>`<span class="flag" title="${esc(tx.trust_levels[k])}">${esc(k)}</span>`).join(' ')+'</span><span><b style="color:var(--text-2)">States</b> '+Object.keys(tx.task_states).map(k=>`<span class="flag" title="${esc(tx.task_states[k])}">${esc(k)}</span>`).join(' ')+'</span>'}).catch(()=>{});
let __live=null;
if(!location.search.includes('noevents')){try{const es=new EventSource('/api/events');es.onmessage=()=>{clearTimeout(__live);__live=setTimeout(()=>{if(!el('compose-ov').classList.contains('open'))load()},150)};}catch(e){}}
load().then(()=>{try{const p=new URLSearchParams(location.search);const f=p.get('folder');const th=p.get('thread');if(f){FOLDER=f;syncNav();renderChrome();renderList()}if(th)openThread(th)}catch(e){}});
if('serviceWorker' in navigator && location.protocol!=='file:'){navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{})}
</script>
</body>
</html>
"""
