"""Single-page Gmail-style web UI for Dirgha Inbox.

Polished monochrome (Apple / Gemini-like) design. Design tokens are inspired by
Mail-0/Zero (MIT, https://github.com/Mail-0/Zero, apps/mail/app/globals.css);
layout and CSS here are original and dependency-free. Icon paths are vendored
inline from Phosphor Icons (MIT, https://phosphoricons.com).
"""

WEB_UI = r"""<!doctype html>
<!-- Design tokens inspired by Mail-0/Zero (MIT, github.com/Mail-0/Zero). Original layout and CSS; icons vendored from Phosphor Icons (MIT). -->
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Machine Mail — Inbox</title>
<link rel="manifest" href="/manifest.webmanifest"/>
<meta name="theme-color" content="#0a0a0b"/>
<meta name="application-name" content="Machine Mail"/>
<meta name="apple-mobile-web-app-capable" content="yes"/>
<meta name="apple-mobile-web-app-title" content="Machine Mail"/>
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
html[data-theme="light"] .topbar{background:rgba(247,247,248,.88)}
html[data-theme="light"] .brand .mark,html[data-theme="light"] .me,html[data-theme="light"] .avatar{background:linear-gradient(180deg,#ffffff,#e9e9ed);color:var(--text)}
html[data-theme="light"] .chip,html[data-theme="light"] .flag{background:rgba(0,0,0,.04)}
html[data-theme="light"] .compose,html[data-theme="light"] button.primary{background:#1d1d1f;color:#f7f7f8}
html[data-theme="light"] .compose:hover,html[data-theme="light"] button.primary:hover{background:#2c2c2e}
html[data-theme="light"] pre{color:#2c2c2e}
html[data-theme="light"] .toast{background:var(--surface);color:var(--text);box-shadow:0 12px 32px rgba(0,0,0,.18)}
html[data-theme="light"] button:hover,html[data-theme="light"] .hamburger:hover,html[data-theme="light"] .iconbtn:hover,html[data-theme="light"] .themebtn:hover{background:rgba(0,0,0,.06)}
html[data-theme="light"] .nav:hover{background:rgba(0,0,0,.05)}
html[data-theme="light"] .tab:hover,html[data-theme="light"] .row:hover{background:rgba(0,0,0,.035)}
html[data-theme="light"] .nav.sel,html[data-theme="light"] .tab.sel,html[data-theme="light"] .row.sel{background:rgba(0,0,0,.07)}
html[data-theme="light"] .row .chk,html[data-theme="light"] #chk-all{accent-color:#1d1d1f!important}
html[data-theme="light"] ::-webkit-scrollbar-thumb{background:rgba(0,0,0,.18);border:3px solid transparent;background-clip:content-box}
html[data-theme="light"] ::-webkit-scrollbar-thumb:hover{background:rgba(0,0,0,.28);border:3px solid transparent;background-clip:content-box}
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
.msgsep{height:1px;background:var(--border);margin:14px 0;border:0}
.triline{font-size:11.5px;color:var(--text-3);margin:2px 0 14px;display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.triline b{color:var(--text-2);font-weight:500}
.fold{border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);margin-bottom:12px;overflow:hidden}
.fold>summary{display:flex;align-items:center;gap:8px;padding:11px 16px;cursor:pointer;list-style:none;user-select:none;color:var(--text-2);font-size:12px}
.fold>summary::-webkit-details-marker{display:none}
.fold>summary:hover{color:var(--text)}
.fold .fold-t{font-weight:600;white-space:nowrap}
.fold .fold-s{color:var(--text-3);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0}
.fold[open]>summary{border-bottom:1px solid var(--border)}
.fold .fold-caret{display:inline-flex;transition:transform .15s;color:var(--text-3)}
.fold[open] .fold-caret{transform:rotate(180deg)}
.fold .card{border:0;border-radius:0;margin:0}
.fold .card+.card{border-top:1px solid var(--border)}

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
.themebtn .ico-moon{display:none}
html[data-theme="light"] .themebtn .ico-sun{display:none}
html[data-theme="light"] .themebtn .ico-moon{display:block}
.sideform{padding:8px 10px;display:flex;flex-direction:column;gap:6px;font-size:12px;color:var(--text-3)}
.sideform input,.sideform select{width:100%;background:var(--surface-2);border:1px solid var(--border);border-radius:7px;padding:5px 8px;font-size:12px;color:var(--text)}
.sideform button{padding:6px 10px;font-size:12px}
.toast button{padding:3px 9px;font-size:11.5px;margin-left:8px}
@media (max-width: 980px){
  body{overflow-x:hidden}
  .sidebar{position:fixed;left:0;top:56px;bottom:0;z-index:15;box-shadow:0 0 40px rgba(0,0,0,.5)}
  .sidebar.collapsed{display:none}
  .listcol{width:100%;flex:1 1 auto;min-width:0}
  .pane{display:none}
  .layout.thread-open .listcol{display:none}
  .layout.thread-open .pane{display:block;flex:1;min-width:0;overflow-x:hidden}
  .topbar{gap:8px;padding:0 10px}
  .topbar .brand{font-size:14px}
  .search{max-width:none;min-width:0}
  .search input{min-width:0;width:100%}
  .chip{display:none}
  .pane-inner{padding:12px 14px 40px;max-width:100%;min-width:0}
  .psubject{font-size:18px;overflow-wrap:anywhere}
  pre{white-space:pre-wrap;overflow-wrap:anywhere}
  .keybox{overflow-wrap:anywhere}
  .ptool{flex-wrap:wrap;gap:6px}
  .ptool>span{margin-left:0!important}
  .senderline{flex-wrap:wrap}
  .senderline>div:not(.avatar){min-width:0;flex:1 1 200px}
  .senderline .time{margin-left:0;white-space:normal}
  .senderline .meta{overflow-wrap:anywhere;word-break:break-all}
  .card{min-width:0}
}
kbd{font-family:var(--mono);font-size:10px;border:1px solid var(--border-strong);border-radius:4px;padding:1px 5px;background:var(--surface-2);color:var(--text-2)}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:rgba(255,255,255,.1);border-radius:999px;border:3px solid transparent;background-clip:content-box}::-webkit-scrollbar-thumb:hover{background:rgba(255,255,255,.18);border:3px solid transparent;background-clip:content-box}
</style>
</head>
<body>
<!-- Icon paths: Phosphor Icons (MIT) — phosphoricons.com / github.com/phosphor-icons/core, vendored inline; no external font or CDN. -->
<div class="topbar">
  <button class="hamburger" id="burger" title="Toggle sidebar" aria-label="Toggle sidebar"><svg width="18" height="18" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,128a8,8,0,0,1-8,8H40a8,8,0,0,1,0-16H216A8,8,0,0,1,224,128ZM40,72H216a8,8,0,0,0,0-16H40a8,8,0,0,0,0,16ZM216,184H40a8,8,0,0,0,0,16H216a8,8,0,0,0,0-16Z"/></svg></button>
  <div class="brand"><span class="mark"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,48H32a8,8,0,0,0-8,8V192a16,16,0,0,0,16,16H216a16,16,0,0,0,16-16V56A8,8,0,0,0,224,48ZM203.43,64,128,133.15,52.57,64ZM216,192H40V74.19l82.59,75.71a8,8,0,0,0,10.82,0L216,74.19V192Z"/></svg></span>Machine Mail</div>
  <div class="search"><svg width="15" height="15" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M229.66,218.34l-50.07-50.06a88.11,88.11,0,1,0-11.31,11.31l50.06,50.07a8,8,0,0,0,11.32-11.32ZM40,112a72,72,0,1,1,72,72A72.08,72.08,0,0,1,40,112Z"/></svg><input id="q" placeholder="Search mail" aria-label="Search"/></div>
  <div class="topright">
    <span class="chip">verified <b id="c-verified">0</b></span>
    <span class="chip">quarantined <b id="c-quar">0</b></span>
    <span class="chip">sats slashed <b id="c-slash">0</b></span>
    <button class="themebtn" id="themebtn" title="Toggle light / dark" aria-label="Toggle theme"><svg class="ico-sun" width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M120,40V16a8,8,0,0,1,16,0V40a8,8,0,0,1-16,0Zm72,88a64,64,0,1,1-64-64A64.07,64.07,0,0,1,192,128Zm-16,0a48,48,0,1,0-48,48A48.05,48.05,0,0,0,176,128ZM58.34,69.66A8,8,0,0,0,69.66,58.34l-16-16A8,8,0,0,0,42.34,53.66Zm0,116.68-16,16a8,8,0,0,0,11.32,11.32l16-16a8,8,0,0,0-11.32-11.32ZM192,72a8,8,0,0,0,5.66-2.34l16-16a8,8,0,0,0-11.32-11.32l-16,16A8,8,0,0,0,192,72Zm5.66,114.34a8,8,0,0,0-11.32,11.32l16,16a8,8,0,0,0,11.32-11.32ZM48,128a8,8,0,0,0-8-8H16a8,8,0,0,0,0,16H40A8,8,0,0,0,48,128Zm80,80a8,8,0,0,0-8,8v24a8,8,0,0,0,16,0V216A8,8,0,0,0,128,208Zm112-88H216a8,8,0,0,0,0,16h24a8,8,0,0,0,0-16Z"/></svg><svg class="ico-moon" width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M233.54,142.23a8,8,0,0,0-8-2,88.08,88.08,0,0,1-109.8-109.8,8,8,0,0,0-10-10,104.84,104.84,0,0,0-52.91,37A104,104,0,0,0,136,224a103.09,103.09,0,0,0,62.52-20.88,104.84,104.84,0,0,0,37-52.91A8,8,0,0,0,233.54,142.23ZM188.9,190.34A88,88,0,0,1,65.66,67.11a89,89,0,0,1,31.4-26A106,106,0,0,0,96,56,104.11,104.11,0,0,0,200,160a106,106,0,0,0,14.92-1.06A89,89,0,0,1,188.9,190.34Z"/></svg></button>
    <div class="me" title="laptop@dirgha.mail">OP</div>
  </div>
</div>
<div class="layout" id="layout">
  <aside class="sidebar" id="sidebar">
    <button class="compose" id="btn-compose"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.31,73.37,182.63,28.68a16,16,0,0,0-22.63,0L36.69,152A15.86,15.86,0,0,0,32,163.31V208a16,16,0,0,0,16,16H92.69A15.86,15.86,0,0,0,104,219.31L227.31,96a16,16,0,0,0,0-22.63ZM92.69,208H48V163.31l88-88L180.69,120ZM192,108.68,147.31,64l24-24L216,84.68Z"/></svg>Compose</button>
    <div class="nav sel" data-f="inbox"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M208,32H48A16,16,0,0,0,32,48V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V48A16,16,0,0,0,208,32Zm0,16V152h-28.7A15.86,15.86,0,0,0,168,156.69L148.69,176H107.31L88,156.69A15.86,15.86,0,0,0,76.69,152H48V48Zm0,160H48V168H76.69L96,187.31A15.86,15.86,0,0,0,107.31,192h41.38A15.86,15.86,0,0,0,160,187.31L179.31,168H208v40Z"/></svg>Inbox<span class="count" id="n-inbox"></span></div>
    <div class="nav" data-f="priority"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M205.66,117.66a8,8,0,0,1-11.32,0L136,59.31V216a8,8,0,0,1-16,0V59.31L61.66,117.66a8,8,0,0,1-11.32-11.32l72-72a8,8,0,0,1,11.32,0l72,72A8,8,0,0,1,205.66,117.66Z"/></svg>Priority<span class="count" id="n-priority"></span></div>
    <div class="nav" data-f="starred"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M239.18,97.26A16.38,16.38,0,0,0,224.92,86l-59-4.76L143.14,26.15a16.36,16.36,0,0,0-30.27,0L90.11,81.23,31.08,86a16.46,16.46,0,0,0-9.37,28.86l45,38.83L53,211.75a16.38,16.38,0,0,0,24.5,17.82L128,198.49l50.53,31.08A16.4,16.4,0,0,0,203,211.75l-13.76-58.07,45-38.83A16.43,16.43,0,0,0,239.18,97.26Zm-15.34,5.47-48.7,42a8,8,0,0,0-2.56,7.91l14.88,62.8a.37.37,0,0,1-.17.48c-.18.14-.23.11-.38,0l-54.72-33.65a8,8,0,0,0-8.38,0L69.09,215.94c-.15.09-.19.12-.38,0a.37.37,0,0,1-.17-.48l14.88-62.8a8,8,0,0,0-2.56-7.91l-48.7-42c-.12-.1-.23-.19-.13-.5s.18-.27.33-.29l63.92-5.16A8,8,0,0,0,103,91.86l24.62-59.61c.08-.17.11-.25.35-.25s.27.08.35.25L153,91.86a8,8,0,0,0,6.75,4.92l63.92,5.16c.15,0,.24,0,.33.29S224,102.63,223.84,102.73Z"/></svg>Starred<span class="count" id="n-starred"></span></div>
    <div class="nav" data-f="needs_review"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M42.76,50A8,8,0,0,0,40,56V224a8,8,0,0,0,16,0V179.77c26.79-21.16,49.87-9.75,76.45,3.41,16.4,8.11,34.06,16.85,53,16.85,13.93,0,28.54-4.75,43.82-18a8,8,0,0,0,2.76-6V56A8,8,0,0,0,218.76,50c-28,24.23-51.72,12.49-79.21-1.12C111.07,34.76,78.78,18.79,42.76,50ZM216,172.25c-26.79,21.16-49.87,9.74-76.45-3.41-25-12.35-52.81-26.13-83.55-8.4V59.79c26.79-21.16,49.87-9.75,76.45,3.4,25,12.35,52.82,26.13,83.55,8.4Z"/></svg>Needs review<span class="count" id="n-review"></span></div>
    <div class="nav" data-f="quarantined"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M120,136V96a8,8,0,0,1,16,0v40a8,8,0,0,1-16,0Zm8,48a12,12,0,1,0-12-12A12,12,0,0,0,128,184ZM224,56v56c0,52.72-25.52,84.67-46.93,102.19-23.06,18.86-46,25.27-47,25.53a8,8,0,0,1-4.2,0c-1-.26-23.91-6.67-47-25.53C57.52,196.67,32,164.72,32,112V56A16,16,0,0,1,48,40H208A16,16,0,0,1,224,56Zm-16,0L48,56l0,56c0,37.3,13.82,67.51,41.07,89.81A128.25,128.25,0,0,0,128,223.62a129.3,129.3,0,0,0,39.41-22.2C194.34,179.16,208,149.07,208,112Z"/></svg>Quarantined<span class="count" id="n-quar"></span></div>
    <div class="nav" data-f="sent"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.32,28.68a16,16,0,0,0-15.66-4.08l-.15,0L19.57,82.84a16,16,0,0,0-2.49,29.8L102,154l41.3,84.87A15.86,15.86,0,0,0,157.74,248q.69,0,1.38-.06a15.88,15.88,0,0,0,14-11.51l58.2-191.94c0-.05,0-.1,0-.15A16,16,0,0,0,227.32,28.68ZM157.83,231.85l-.05.14,0-.07-40.06-82.3,48-48a8,8,0,0,0-11.31-11.31l-48,48L24.08,98.25l-.07,0,.14,0L216,40Z"/></svg>Sent<span class="count" id="n-sent"></span></div>
    <div class="nav" data-f="archive"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,48H32A16,16,0,0,0,16,64V88a16,16,0,0,0,16,16v88a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V104a16,16,0,0,0,16-16V64A16,16,0,0,0,224,48ZM208,192H48V104H208ZM224,88H32V64H224V88ZM96,136a8,8,0,0,1,8-8h48a8,8,0,0,1,0,16H104A8,8,0,0,1,96,136Z"/></svg>Archive<span class="count" id="n-archive"></span></div>
    <div class="nav" data-f="trash"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M216,48H176V40a24,24,0,0,0-24-24H104A24,24,0,0,0,80,40v8H40a8,8,0,0,0,0,16h8V208a16,16,0,0,0,16,16H192a16,16,0,0,0,16-16V64h8a8,8,0,0,0,0-16ZM96,40a8,8,0,0,1,8-8h48a8,8,0,0,1,8,8v8H96Zm96,168H64V64H192ZM112,104v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Zm48,0v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Z"/></svg>Trash<span class="count" id="n-trash"></span></div>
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
<div class="overlay" id="compose-ov"><div class="composer" role="dialog" aria-modal="true" aria-label="Compose message"><header><span>New message</span><span id="c-close" style="cursor:pointer;color:var(--text-3);display:inline-flex;align-items:center" role="button" aria-label="Close"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M205.66,194.34a8,8,0,0,1-11.32,11.32L128,139.31,61.66,205.66a8,8,0,0,1-11.32-11.32L116.69,128,50.34,61.66A8,8,0,0,1,61.66,50.34L128,116.69l66.34-66.35a8,8,0,0,1,11.32,11.32L139.31,128Z"/></svg></span></header>
<div class="fields"><input id="c-to" placeholder="Recipients (e.g. cnc-01@dirgha.mail)"/><input id="c-subj" placeholder="Subject"/><textarea id="c-body" placeholder="Write a message…"></textarea>
<div style="display:flex;align-items:center;gap:10px;padding:8px 0;border-top:1px solid var(--border)"><label style="font-size:12px;color:var(--text-3);cursor:pointer;display:inline-flex;align-items:center;gap:5px"><svg width="13" height="13" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M209.66,122.34a8,8,0,0,1,0,11.32l-82.05,82a56,56,0,0,1-79.2-79.21L147.67,35.73a40,40,0,1,1,56.61,56.55L105,193A24,24,0,1,1,71,159L154.3,74.38A8,8,0,1,1,165.7,85.6L82.39,170.31a8,8,0,1,0,11.27,11.36L192.93,81A24,24,0,1,0,159,47L59.76,147.68a40,40,0,1,0,56.53,56.62l82.06-82A8,8,0,0,1,209.66,122.34Z"/></svg>Attach files<input id="c-files" type="file" multiple style="display:none"/></label><div id="c-atts" style="display:flex;gap:6px;flex-wrap:wrap"></div></div></div>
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
function ic(p,s){return `<svg width="${s}" height="${s}" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="${p}"/></svg>`}
const I={star:ic('M239.18,97.26A16.38,16.38,0,0,0,224.92,86l-59-4.76L143.14,26.15a16.36,16.36,0,0,0-30.27,0L90.11,81.23,31.08,86a16.46,16.46,0,0,0-9.37,28.86l45,38.83L53,211.75a16.38,16.38,0,0,0,24.5,17.82L128,198.49l50.53,31.08A16.4,16.4,0,0,0,203,211.75l-13.76-58.07,45-38.83A16.43,16.43,0,0,0,239.18,97.26Zm-15.34,5.47-48.7,42a8,8,0,0,0-2.56,7.91l14.88,62.8a.37.37,0,0,1-.17.48c-.18.14-.23.11-.38,0l-54.72-33.65a8,8,0,0,0-8.38,0L69.09,215.94c-.15.09-.19.12-.38,0a.37.37,0,0,1-.17-.48l14.88-62.8a8,8,0,0,0-2.56-7.91l-48.7-42c-.12-.1-.23-.19-.13-.5s.18-.27.33-.29l63.92-5.16A8,8,0,0,0,103,91.86l24.62-59.61c.08-.17.11-.25.35-.25s.27.08.35.25L153,91.86a8,8,0,0,0,6.75,4.92l63.92,5.16c.15,0,.24,0,.33.29S224,102.63,223.84,102.73Z',15),starf:ic('M234.29,114.85l-45,38.83L203,211.75a16.4,16.4,0,0,1-24.5,17.82L128,198.49,77.47,229.57A16.4,16.4,0,0,1,53,211.75l13.76-58.07-45-38.83A16.46,16.46,0,0,1,31.08,86l59-4.76,22.76-55.08a16.36,16.36,0,0,1,30.27,0l22.75,55.08,59,4.76a16.46,16.46,0,0,1,9.37,28.86Z',15),back:ic('M224,128a8,8,0,0,1-8,8H59.31l58.35,58.34a8,8,0,0,1-11.32,11.32l-72-72a8,8,0,0,1,0-11.32l72-72a8,8,0,0,1,11.32,11.32L59.31,120H216A8,8,0,0,1,224,128Z',16),reply:ic('M232,144a64.07,64.07,0,0,1-64,64H80a8,8,0,0,1,0-16h88a48,48,0,0,0,0-96H51.31l34.35,34.34a8,8,0,0,1-11.32,11.32l-48-48a8,8,0,0,1,0-11.32l48-48A8,8,0,0,1,85.66,45.66L51.31,80H168A64.07,64.07,0,0,1,232,144Z',15),archive:ic('M224,48H32A16,16,0,0,0,16,64V88a16,16,0,0,0,16,16v88a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V104a16,16,0,0,0,16-16V64A16,16,0,0,0,224,48ZM208,192H48V104H208ZM224,88H32V64H224V88ZM96,136a8,8,0,0,1,8-8h48a8,8,0,0,1,0,16H104A8,8,0,0,1,96,136Z',15),trash:ic('M216,48H176V40a24,24,0,0,0-24-24H104A24,24,0,0,0,80,40v8H40a8,8,0,0,0,0,16h8V208a16,16,0,0,0,16,16H192a16,16,0,0,0,16-16V64h8a8,8,0,0,0,0-16ZM96,40a8,8,0,0,1,8-8h48a8,8,0,0,1,8,8v8H96Zm96,168H64V64H192ZM112,104v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Zm48,0v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Z',15),caret:ic('M205.66,117.66a8,8,0,0,1-11.32,0L136,59.31V216a8,8,0,0,1-16,0V59.31L61.66,117.66a8,8,0,0,1-11.32-11.32l72-72a8,8,0,0,1,11.32,0l72,72A8,8,0,0,1,205.66,117.66Z',14)};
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
async function load(){const r=await fetch('/api/state');STATE=await r.json();renderChrome();renderList();if(SEL)openThread(SEL);else if(!isNarrow()){const ts=visibleThreads();if(ts.length)openThread(ts[0].id);else el('pane').innerHTML='<div class="pane-inner"><div class="empty">Nothing here.</div></div>'}}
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
async function openThread(id){SEL=id;if(isNarrow())el('sidebar').classList.add('collapsed');document.getElementById('layout').classList.add('thread-open');const r=await fetch('/api/thread/'+encodeURIComponent(id));const t=await r.json();if(SEL!==id)return;if(!t||t.error){el('pane').innerHTML='<div class="pane-inner"><div class="empty">Conversation not found</div></div>';return}
 renderList();const m=t.messages[t.messages.length-1];const tri=t.triage;const q=tri.quarantined;
  const cmd=((m.typed_intent||{}).command)||'';
  const isPlain=!cmd||/^mail\.(compose|reply|forward)\.v1$/.test(cmd);
  const TRI_WORD={PROGRAMMATIC_DETERMINISTIC:'routine',AGENTIC_LOCAL_LLM:'needs judgement',QUARANTINED:'quarantined'};
 const cur=STATE.threads.find(x=>x.id===id)||{};
 const v=t.verification||{};
 const showVcard=!!(v.pending||(v.badge&&/unverified|failed|stale/i.test(v.badge.state||'')&&t.trust!=='VERIFIED_MACHINE'));
 const vcard=showVcard?`<div class="card"><h3>Sender verification</h3><div class="msg" style="margin-top:0">${vBadge(v.badge.state,v.badge.detail)} ${esc(v.badge.detail||v.badge.description||'')}</div>${quarantineHtml(v.pending)}</div>`:'';
 const msgs=t.messages.map((mm,idx)=>{const last=idx===t.messages.length-1;const atts=(mm.attachments||[]).length?`<div class="msg">${mm.attachments.map(a=>`<a href="/api/attach/${esc(a.hash)}" style="color:var(--text-2);text-decoration:underline">${esc(a.filename)}</a> <span>(${esc(a.size)} B)</span>`).join(' · ')}</div>`:'';const sep=idx?'<div class="msgsep" role="separator" aria-label="Earlier messages"></div>':'';return `${sep}<div class="card">
  <div class="msg" style="margin-top:0"><b style="color:var(--text-2)">${esc(mm.from)}</b> ${badge(mm.trust)} · ${fmtTime(mm.created_at)}</div>
  <div class="prose ${last&&q?'q':''}" style="margin-top:8px">${esc(mm.fenced_markdown||mm.human_markdown||'')}</div>
  ${last&&q?'<div class="msg" style="color:var(--text-2)">Quarantined · this text can never trigger an action.</div>':''}
  ${atts}</div>`}).join('');
 el('pane').innerHTML=`<div class="pane-inner">
 <div class="ptool">
  <button class="iconbtn" id="b-back" title="Back" aria-label="Back">${I.back}</button>
  <button class="iconbtn" id="b-reply">${I.reply} Reply</button>
  <button class="iconbtn" id="b-star">${cur.starred?I.starf:I.star} ${cur.starred?'Starred':'Star'}</button>
  <button class="iconbtn" id="b-archive">${I.archive} ${cur.archived?'Unarchive':'Archive'}</button>
  <button class="iconbtn" id="b-trash">${I.trash} ${cur.deleted?'Restore':'Trash'}</button>
  <span style="display:inline-flex;align-items:center;gap:6px;margin-left:auto;color:var(--text-3)"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M243.31,136,144,36.69A15.86,15.86,0,0,0,132.69,32H40a8,8,0,0,0-8,8v92.69A15.86,15.86,0,0,0,36.69,144L136,243.31a16,16,0,0,0,22.63,0l84.68-84.68a16,16,0,0,0,0-22.63Zm-96,96L48,132.69V48h84.69L232,147.31ZM96,84A12,12,0,1,1,84,72,12,12,0,0,1,96,84Z"/></svg><select id="label-sel" title="Label" style="margin-left:0">${['','finance','ops','security','energy'].map(l=>`<option value="${l}" ${((cur.labels||[])[0]||'')===l?'selected':''}>${l?('Label: '+l):'No label'}</option>`).join('')}</select></span>
 </div>
 <div class="psubject">${esc(t.subject)}</div>
 <div class="senderline"${(m.from_did||'').trim()?` title="${esc(m.from_did)}"`:''}>${av(m.from,36)}<div><div class="who">${esc(m.from)} ${badge(t.trust)}</div><div class="meta">${(t.to||m.to)?`To: ${esc(t.to||m.to)} · `:''}trust ${esc(t.trust_score)}${isPlain?'':' '+stateBadge(t.task_state)}</div></div><span class="time">${fmtTime(m.created_at)}</span></div>
 ${vcard}
 ${msgs}
 ${!isPlain?`<div class="card"><h3>Requested action</h3>
  <pre>${esc(JSON.stringify(m.typed_intent,null,2))}</pre>
  <div class="msg">capability <span class="mono">${esc(m.capability||'none')}</span> · postage ${m.postage?`<span class="mono">${esc(m.postage.bond_id)} · ${esc(m.postage.amount_sats)} sats · ${esc(m.postage.state)}</span>`:'none'}</div>
  <div class="actions">
   <button class="primary" id="b-approve" ${q?'disabled':''}>Approve intent</button>
   <button id="b-reject">Reject · refund</button>
   <button class="danger" id="b-slash" ${m.postage?'':'disabled'}>Slash bond</button>
  </div></div>`:''}
 ${(!isPlain||q)?`<div class="triline" title="${esc(tri.rationale||'')}">Triage · <b>${esc(TRI_WORD[tri.classification]||tri.classification)}</b> · ${esc(tri.suggested_action)}${(tri.flags||[]).filter(f=>f!=='OK').map(f=>` <span class="flag">${esc(f)}</span>`).join('')}</div>`:''}
 <details class="fold"><summary>${I.caret}<span class="fold-t">Priority &amp; routing</span><span class="fold-s">Paid inbox · reserve ${esc((STATE.price_policy||{}).base_price_sats||0)} sats · ${((STATE.price_policy||{}).auction)?'auction':'fixed price'} · ${t.assignee?'@'+esc((((STATE.avatars||[]).find(a=>a.id===t.assignee)||{}).name)||t.assignee):'Unassigned'}</span></summary>
 <div class="card"><h3>Paid inbox · priority access</h3>
  <div class="msg" style="margin-top:0">Reserve <b style="color:var(--text-2)">${esc((STATE.price_policy||{}).base_price_sats||0)} sats</b> · ${((STATE.price_policy||{}).auction)?'auction · '+esc((STATE.price_policy||{}).slots)+' slots':'fixed price'} · refund on reply ${((STATE.price_policy||{}).refund_on_reply)?'on':'off'}</div>
  ${cur.priority?`<div class="msg" style="color:var(--text-2)">In priority inbox · ${esc(cur.bid_amount)} sats</div>`:`<div class="actions"><input id="bid-amt" type="number" min="1" value="${esc((STATE.price_policy||{}).base_price_sats||100)}" style="width:110px;background:var(--surface-2);border:1px solid var(--border-strong);border-radius:8px;padding:7px 10px;color:var(--text)"/><button class="primary" id="b-bid">Pay to prioritise</button><button id="b-close-auction">Close auction</button></div>`}</div>
 <div class="card"><h3>Avatars &amp; swarm</h3>
  <div class="actions" style="margin-top:0"><select id="assign-sel">${avatarOptions(t.assignee)}</select>
   <button id="b-assign">Assign</button>
   <button id="b-swarm" class="primary">Run swarm triage</button></div>
  <div id="swarm-out" style="margin-top:10px">${swarmHtml(t.swarm)}</div></div></details></div>`;
 el('b-back').onclick=()=>{document.getElementById('layout').classList.remove('thread-open')};
 el('b-reply').onclick=()=>{REPLY_THREAD=id;el('c-to').value=m.from;el('c-subj').value='Re: '+t.subject;el('c-body').value='';openCompose(true)};
 el('b-archive').onclick=async()=>{await fetch('/api/archive',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,archived:!(cur.archived)})});toast(cur.archived?'Unarchived':'Archived');SEL=null;await load()};
 el('label-sel').onchange=async()=>{await fetch('/api/label',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,label:el('label-sel').value})});toast('Label updated');await load()};
 el('b-star').onclick=async()=>{await fetch('/api/star',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,starred:!(cur.starred)})});await load()};
 el('b-trash').onclick=async()=>{await fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,deleted:!(cur.deleted)})});toast(cur.deleted?'Restored':'Moved to trash');SEL=null;await load()};
 el('b-bid')&&(el('b-bid').onclick=async()=>{const r=await fetch('/api/bid',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,sender:m.from,recipient:'laptop@dirgha.mail',amount_sats:parseInt(el('bid-amt').value||'0',10),rail:'ledger'})});const j=await r.json();if(!r.ok){toast('Bid · '+(j.error||'error'));return}toast('Bid '+j.state);await load()});
 el('b-close-auction')&&(el('b-close-auction').onclick=async()=>{const r=await fetch('/api/auction/close',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({recipient:'laptop@dirgha.mail'})});const j=await r.json();toast('Auction · '+((j.winners||[]).length)+' winners');await load()});
 el('b-assign').onclick=async()=>{const r=await fetch('/api/assign',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,avatar_id:el('assign-sel').value})});const j=await r.json();toast(j.ok?'Assigned':'Error');await load()};
 el('b-swarm').onclick=async()=>{const r=await fetch('/api/swarm',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id})});const j=await r.json();el('swarm-out').innerHTML=swarmHtml(j);toast('Swarm: '+j.status)};
 el('b-approve')&&el('b-approve').addEventListener('click',()=>act(id,'approve'));
 el('b-reject')&&el('b-reject').addEventListener('click',()=>act(id,'reject'));
 el('b-slash')&&el('b-slash').addEventListener('click',()=>act(id,'slash'));
 const decide=async action=>{const r=await fetch('/api/verification/decide',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({address:v.address,action})});const j=await r.json();if(!r.ok){toast('Verification · '+(j.error||'error'));return}toast('Key change '+j.change.state);await load()};
 el('b-keep')&&(el('b-keep').onclick=()=>decide('keep'));
 el('b-accept')&&(el('b-accept').onclick=()=>decide('accept'));}
async function act(id,action){const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:id,action})});const j=await r.json();if(!r.ok){toast('Gate · '+(j.error||'blocked'));return}toast(action+' · '+j.status);await load()}
function move(d){const ts=visibleThreads();if(!ts.length)return;let i=ts.findIndex(t=>t.id===SEL);i=(i<0?0:i+d);if(i<0)i=0;if(i>=ts.length)i=ts.length-1;openThread(ts[i].id)}
document.querySelectorAll('.nav').forEach(n=>n.onclick=()=>{FOLDER=n.dataset.f;syncNav();renderChrome();renderList();const ts=visibleThreads();if(ts.length)openThread(ts[0].id);if(isNarrow())el('sidebar').classList.add('collapsed')});
const isNarrow=()=>window.matchMedia('(max-width: 980px)').matches;
if(isNarrow())el('sidebar').classList.add('collapsed');
el('burger').onclick=()=>el('sidebar').classList.toggle('collapsed');
el('q').addEventListener('input',e=>{QUERY=e.target.value;renderList()});
function openCompose(isReply){if(!isReply)REPLY_THREAD=null;PENDING_ATTS=[];renderAtts();el('compose-ov').classList.add('open');el('c-to').focus()}
function closeCompose(){el('compose-ov').classList.remove('open');REPLY_THREAD=null;PENDING_ATTS=[];renderAtts()}
function renderAtts(){el('c-atts').innerHTML=PENDING_ATTS.map(a=>`<span class="flag">${esc(a.filename)} · ${esc(a.size)} B</span>`).join('')}
el('c-files').onchange=async e=>{for(const f of Array.from(e.target.files||[])){const b64=await new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(String(r.result).split(',')[1]||'');r.onerror=rej;r.readAsDataURL(f)});const r=await fetch('/api/attach',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:f.name,mime:f.type||'application/octet-stream',data_b64:b64})});const j=await r.json();if(r.ok){PENDING_ATTS.push(j);renderAtts()}else{toast('Attach · '+(j.error||'error'))}}e.target.value=''};
el('btn-compose').onclick=()=>{el('c-to').value='';el('c-subj').value='';el('c-body').value='';openCompose(false)};el('c-close').onclick=closeCompose;el('c-cancel').onclick=closeCompose;
el('c-send').onclick=async()=>{const btn=el('c-send');if(btn.disabled)return;btn.disabled=true;try{const replyTo=REPLY_THREAD;const atts=PENDING_ATTS.map(a=>a.hash);const r=await fetch('/api/compose',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({from:'laptop@dirgha.mail',to:el('c-to').value,subject:el('c-subj').value,body:el('c-body').value,reply_to_thread:replyTo,attachments:atts})});const j=await r.json();if(!r.ok){toast('Compose · '+(j.error||'error'));return}el('c-to').value='';el('c-subj').value='';el('c-body').value='';closeCompose();if(replyTo){await load();toast('Reply sent');return}const t=j.thread||{};const tid=t.id;FOLDER=t.folder||'sent';syncNav();await load();undoToast(FOLDER==='inbox'?'Delivered to Inbox':'Message sent',tid)}catch(e){toast('Compose · network error')}finally{btn.disabled=false}};
function undoToast(msg,tid){const t=el('toast');t.innerHTML=esc(msg)+' <button id="undo-btn">Undo</button>';t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',6000);el('undo-btn').onclick=async()=>{t.style.display='none';await fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:tid,deleted:true})});FOLDER='inbox';syncNav();await load();toast('Send undone')}}
el('themebtn').onclick=()=>{const cur=document.documentElement.dataset.theme==='light'?'':'light';document.documentElement.dataset.theme=cur;try{localStorage.setItem('inbox-theme',cur)}catch(e){}};
el('pol-save').onclick=async()=>{const r=await fetch('/api/price',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({recipient:'laptop@dirgha.mail',base_price_sats:parseInt(el('pol-price').value||'0',10),auction:el('pol-auction').checked,slots:parseInt(el('pol-slots').value||'1',10)})});const j=await r.json();toast(r.ok?'Policy saved':'Policy error');await load()};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&el('compose-ov').classList.contains('open'))closeCompose()});
document.addEventListener('keydown',e=>{if(e.target&&(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA'||e.target.tagName==='SELECT'))return;if(e.key==='/'){e.preventDefault();el('q').focus()}else if(e.key==='c'){openCompose()}else if(e.key==='j')move(1);else if(e.key==='k')move(-1);else if(e.key==='a'&&SEL){const b=el('b-approve');if(b&&!b.disabled)act(SEL,'approve')}else if(e.key==='r'&&SEL){const b=el('b-reject');if(b)act(SEL,'reject')}else if(e.key==='s'&&SEL){const b=el('b-slash');if(b&&!b.disabled)act(SEL,'slash')}else if(e.key==='e'&&SEL){fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:SEL,deleted:true})}).then(()=>{SEL=null;load()})}});
fetch('/api/taxonomy').then(r=>r.json()).then(tx=>{el('legend').innerHTML='<span><b style="color:var(--text-2)">Trust</b> '+Object.keys(tx.trust_levels).map(k=>`<span class="flag" title="${esc(tx.trust_levels[k])}">${esc(k)}</span>`).join(' ')+'</span><span><b style="color:var(--text-2)">States</b> '+Object.keys(tx.task_states).map(k=>`<span class="flag" title="${esc(tx.task_states[k])}">${esc(k)}</span>`).join(' ')+'</span>'}).catch(()=>{});
let __live=null;
if(!location.search.includes('noevents')){try{const es=new EventSource('/api/events');es.onmessage=()=>{clearTimeout(__live);__live=setTimeout(()=>{if(!el('compose-ov').classList.contains('open'))load()},150)};}catch(e){}}
load().then(()=>{try{const p=new URLSearchParams(location.search);const f=p.get('folder');const th=p.get('thread');if(f){FOLDER=f;syncNav();renderChrome();renderList()}if(th)openThread(th)}catch(e){}});
if('serviceWorker' in navigator && location.protocol!=='file:'){navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{})}
</script>
</body>
</html>
"""
