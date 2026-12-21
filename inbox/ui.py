"""Single-page desktop mail web console for Dirgha Inbox.

Monochrome three-pane mail shell in the spirit of desktop mail clients (original
markup, CSS and JS; stdlib only, zero external resources). Design tokens are
inspired by Mail-0/Zero (MIT, https://github.com/Mail-0/Zero,
apps/mail/app/globals.css); layout and CSS here are original and
dependency-free. Icon paths are vendored inline from Phosphor Icons (MIT,
https://phosphoricons.com, @phosphor-icons/core@2.1.1 regular).
"""

WEB_UI = r"""<!doctype html>
<!-- Design tokens inspired by Mail-0/Zero (MIT, github.com/Mail-0/Zero). Original layout and CSS; icons vendored from Phosphor Icons (MIT). -->
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Machine Mail — Inbox</title>
<link rel="manifest" href="/manifest.webmanifest"/>
<meta name="theme-color" content="#0b0b0d"/>
<meta name="csrf-token" content=""/>
<meta name="application-name" content="Machine Mail"/>
<meta name="apple-mobile-web-app-capable" content="yes"/>
<meta name="apple-mobile-web-app-title" content="Machine Mail"/>
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent"/>
<link rel="apple-touch-icon" href="/icon-192.png"/>
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png"/>
<style>
/* ---------- tokens ---------- */
:root{
  --top:52px;
  --bg:#0b0b0d;--bg-side:#111113;--bg-top:#0e0e10;--bg-list:#0e0e10;
  --surface:#141416;--surface-2:#19191c;--surface-3:#1b1b1f;
  --code-bg:#101013;
  --pane-glow:rgba(255,255,255,.035);
  --border:rgba(255,255,255,.07);--border-strong:rgba(255,255,255,.13);--border-faint:rgba(255,255,255,.05);
  --chk:rgba(255,255,255,.38);
  --text:#f5f5f7;--text-2:#c4c4cc;--text-3:#9c9ca6;--text-code:#d6d6de;
  --hover:rgba(255,255,255,.045);--hover-2:rgba(255,255,255,.085);--sel:rgba(255,255,255,.08);--sel-strong:rgba(255,255,255,.10);
  --row-unread:rgba(255,255,255,.022);
  --primary-bg:#f5f5f7;--primary-fg:#0b0b0d;--primary-hover:#ffffff;
  --badge-bg:rgba(255,255,255,.07);--badge-strong:rgba(255,255,255,.13);
  --avatar-a:#2f2f37;--avatar-b:#1d1d22;--avatar-fg:#e4e4ea;--avatar-border:rgba(255,255,255,.10);
  --av1-a:#26262c;--av1-b:#18181c;--av1-fg:#d2d2da;
  --av2-a:#37373f;--av2-b:#222228;--av2-fg:#efeff4;
  --mark-a:#2c2c33;--mark-b:#18181c;
  --toast-bg:#1f1f24;--toast-fg:#f5f5f7;--toast-border:rgba(255,255,255,.12);
  --sb:rgba(255,255,255,.12);--sb-h:rgba(255,255,255,.24);
  --select-bg:rgba(255,255,255,.22);
  --shadow:0 28px 70px rgba(0,0,0,.66),0 2px 10px rgba(0,0,0,.5);
  --shadow-sm:0 1px 2px rgba(0,0,0,.5);
  --shadow-btn:0 1px 1px rgba(0,0,0,.25),0 6px 16px rgba(0,0,0,.28);
  --ring:0 0 0 3px rgba(255,255,255,.08);
  --radius:14px;--radius-sm:10px;
  --font:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI Variable","Segoe UI",Inter,system-ui,sans-serif;
  --mono:"SF Mono","JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  color-scheme:dark;
}
html[data-theme="light"]{
  --bg:#f7f7f8;--bg-side:#f1f1f3;--bg-top:#f4f4f6;--bg-list:#ffffff;
  --surface:#ffffff;--surface-2:#f4f4f6;--surface-3:#ebebef;
  --code-bg:#f6f6f8;
  --pane-glow:rgba(255,255,255,.75);
  --border:rgba(0,0,0,.08);--border-strong:rgba(0,0,0,.15);--border-faint:rgba(0,0,0,.055);
  --chk:rgba(0,0,0,.42);
  --text:#1d1d1f;--text-2:#424248;--text-3:#66666e;--text-code:#26262a;
  --hover:rgba(0,0,0,.04);--hover-2:rgba(0,0,0,.07);--sel:rgba(0,0,0,.065);--sel-strong:rgba(0,0,0,.085);
  --row-unread:#fafafa;
  --primary-bg:#1d1d1f;--primary-fg:#f7f7f8;--primary-hover:#2f2f34;
  --badge-bg:rgba(0,0,0,.055);--badge-strong:rgba(0,0,0,.085);
  --avatar-a:#ffffff;--avatar-b:#e6e6eb;--avatar-fg:#34343a;--avatar-border:rgba(0,0,0,.10);
  --av1-a:#f1f1f4;--av1-b:#e0e0e6;--av1-fg:#3c3c43;
  --av2-a:#e9e9ee;--av2-b:#d6d6dd;--av2-fg:#2a2a30;
  --mark-a:#ffffff;--mark-b:#e9e9ee;
  --toast-bg:#1d1d1f;--toast-fg:#f5f5f7;--toast-border:transparent;
  --sb:rgba(0,0,0,.18);--sb-h:rgba(0,0,0,.32);
  --select-bg:rgba(0,0,0,.15);
  --shadow:0 28px 64px rgba(0,0,0,.18),0 2px 8px rgba(0,0,0,.07);
  --shadow-sm:0 1px 2px rgba(0,0,0,.07);
  --shadow-btn:0 1px 1px rgba(0,0,0,.05),0 6px 16px rgba(0,0,0,.10);
  --ring:0 0 0 3px rgba(0,0,0,.06);
  color-scheme:light;
}

/* ---------- base ---------- */
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font:13.5px/1.45 var(--font);letter-spacing:-.003em;-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;overflow:hidden}
button,input,textarea,select{font:inherit;color:inherit;letter-spacing:inherit}
button{cursor:pointer}
svg{display:block;flex:none}
::selection{background:var(--select-bg)}
:focus-visible{outline:none;outline:2px solid var(--text);outline-offset:2px;border-radius:6px}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--sb);border-radius:999px;border:3px solid transparent;background-clip:content-box}
::-webkit-scrollbar-thumb:hover{background:var(--sb-h);border:3px solid transparent;background-clip:content-box}
kbd{font-family:var(--mono);font-size:10px;border:1px solid var(--border-strong);border-radius:5px;padding:1.5px 5px;background:var(--surface-2);color:var(--text-2);line-height:1.4;letter-spacing:0}

/* ---------- top bar ---------- */
.topbar{display:grid;grid-template-columns:minmax(max-content,1fr) minmax(0,500px) minmax(max-content,1fr);align-items:center;gap:12px;height:var(--top);padding:0 14px;background:var(--bg-top);border-bottom:1px solid var(--border);position:relative;z-index:20}
.tb-left{display:flex;align-items:center;gap:6px;min-width:0}
.hamburger{display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:8px;color:var(--text-2);cursor:pointer;border:0;background:transparent;transition:background .12s,color .12s}
.hamburger:hover{background:var(--hover-2);color:var(--text)}
.brand{display:flex;align-items:center;gap:9px;font-size:14.5px;font-weight:650;letter-spacing:-.022em;white-space:nowrap;padding-left:2px}
.brand .mark{display:flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:8px;background:linear-gradient(180deg,var(--mark-a),var(--mark-b));border:1px solid var(--border-strong);color:var(--text);box-shadow:var(--shadow-sm),inset 0 1px 0 rgba(255,255,255,.06)}
html[data-theme="light"] .brand .mark{box-shadow:var(--shadow-sm)}
.search{display:flex;align-items:center;gap:8px;height:34px;padding:0 7px 0 12px;background:var(--surface);border:1px solid var(--border);border-radius:10px;color:var(--text-3);transition:border-color .15s,background .15s,box-shadow .15s;min-width:0}
.search svg{opacity:.75}
.search:focus-within{border-color:var(--border-strong);background:var(--surface-2);box-shadow:var(--ring)}
.search input{flex:1;min-width:0;background:transparent;border:0;outline:none;color:var(--text);font-size:13.5px;padding:0}
.search input::placeholder{color:var(--text-3)}
.searchkbd{flex:none;font-size:10px;padding:2px 6px;color:var(--text-3);background:var(--surface-2);border-color:var(--border);border-radius:5px}
.topright{display:flex;align-items:center;gap:5px;justify-self:end;min-width:0}
.chip{display:inline-flex;align-items:center;gap:5px;height:28px;font-size:11px;font-weight:500;padding:0 9px;border-radius:999px;background:var(--badge-bg);color:var(--text-3);white-space:nowrap;line-height:1}
.chip svg{opacity:.72}
.chip b{color:var(--text);font-weight:650;font-variant-numeric:tabular-nums}
.themebtn{display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;border-radius:8px;background:transparent;border:0;color:var(--text-2);cursor:pointer;transition:background .12s,color .12s;margin-left:2px}
.themebtn:hover{background:var(--hover-2);color:var(--text)}
.themebtn .ico-moon{display:none}
html[data-theme="light"] .themebtn .ico-sun{display:none}
html[data-theme="light"] .themebtn .ico-moon{display:block}
.themebtn.signoutbtn{width:auto;padding:0 10px;font:inherit;font-size:12px;font-weight:600}
.me{width:28px;height:28px;border-radius:50%;background:linear-gradient(180deg,var(--mark-a),var(--mark-b));border:1px solid var(--border-strong);display:flex;align-items:center;justify-content:center;font-weight:650;font-size:10.5px;color:var(--text-2);margin-left:2px;letter-spacing:.02em;user-select:none}

/* ---------- layout ---------- */
.layout{display:flex;height:calc(100vh - var(--top));min-height:0}

/* ---------- sidebar ---------- */
.sidebar{width:244px;flex:0 0 244px;border-right:1px solid var(--border);background:var(--bg-side);padding:14px 12px 18px;overflow-y:auto;overflow-x:hidden;display:flex;flex-direction:column;min-height:0}
.sidebar.collapsed{display:none}
.compose{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;height:40px;background:var(--primary-bg);color:var(--primary-fg);border:0;border-radius:999px;padding:0 16px;margin:2px 0 6px;font-weight:650;font-size:13.5px;letter-spacing:-.005em;cursor:pointer;box-shadow:var(--shadow-btn);transition:background .15s,transform .08s}
.compose:hover{background:var(--primary-hover)}
.compose:active{transform:scale(.985)}
.side-title{font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--text-3);padding:16px 10px 6px;font-weight:650}
.navlist{display:flex;flex-direction:column;gap:2px}
.nav{display:flex;align-items:center;gap:10px;height:34px;padding:0 10px;border-radius:9px;cursor:pointer;color:var(--text-2);font-size:13.5px;font-weight:500;user-select:none;transition:background .12s,color .12s;position:relative}
.nav svg{opacity:.7;transition:opacity .12s}
.nav:hover{background:var(--hover);color:var(--text)}
.nav:hover svg{opacity:1}
.nav.sel{background:var(--sel-strong);color:var(--text);font-weight:600;box-shadow:inset 0 0 0 1px var(--border)}
.nav.sel svg{opacity:1}
.nav .count{margin-left:auto;font-size:11.5px;color:var(--text-3);font-variant-numeric:tabular-nums;font-weight:550;min-width:14px;text-align:right}
.nav.sel .count{color:var(--text-2)}
.avlist{display:flex;flex-direction:column;gap:1px}
.avrow{display:flex;align-items:center;gap:9px;padding:5px 10px;border-radius:9px;min-width:0;transition:background .12s}
.avrow:hover{background:var(--hover)}
.avmini{width:24px;height:24px;flex:0 0 24px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:9.5px;font-weight:650;color:var(--avatar-fg);background:linear-gradient(180deg,var(--avatar-a),var(--avatar-b));border:1px solid var(--avatar-border);letter-spacing:.02em}
.avmini.av-1{background:linear-gradient(180deg,var(--av1-a),var(--av1-b));color:var(--av1-fg)}
.avmini.av-2{background:linear-gradient(180deg,var(--av2-a),var(--av2-b));color:var(--av2-fg)}
.avtxt{display:flex;flex-direction:column;min-width:0;line-height:1.3}
.avtxt b{color:var(--text);font-weight:600;font-size:12.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.avtxt i{font-style:normal;font-size:11px;color:var(--text-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.avrow .n{margin-left:auto;font-size:10.5px;font-weight:600;color:var(--text-2);font-variant-numeric:tabular-nums;flex:none;min-width:20px;height:18px;padding:0 6px;border-radius:999px;background:var(--badge-bg);display:inline-flex;align-items:center;justify-content:center}
.sideform{display:grid;grid-template-columns:1fr 1fr;gap:8px;align-items:end;padding:10px;margin:0;border:1px solid var(--border);border-radius:12px;background:var(--surface);font-size:12px;color:var(--text-3)}
.polf{display:flex;flex-direction:column;gap:4px;min-width:0}
.sideform .polf:nth-child(1){grid-row:1;grid-column:1}
.sideform .polf:nth-child(2){grid-row:2;grid-column:1/-1}
.sideform .polf:nth-child(3){grid-row:1;grid-column:2}
.polf>span:first-child{font-size:9.5px;letter-spacing:.08em;text-transform:uppercase;color:var(--text-3);font-weight:650}
.polbox{display:flex;align-items:center;gap:5px;background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:0 8px;height:30px;transition:border-color .12s}
.polbox:focus-within{border-color:var(--text-3)}
.polbox input{flex:1;min-width:0;width:100%;background:transparent;border:0;outline:none;color:var(--text);font-size:12.5px;font-variant-numeric:tabular-nums;height:100%;padding:0}
.polbox input::-webkit-inner-spin-button,.polbox input::-webkit-outer-spin-button{-webkit-appearance:none;margin:0}
.polbox em{font-style:normal;font-size:10.5px;color:var(--text-3)}
.polcheck{flex-direction:row;align-items:center;justify-content:space-between;height:28px;cursor:pointer}
.polcheck>span:first-child{padding-top:0}
input#pol-auction{-webkit-appearance:none;appearance:none;width:32px;height:19px;border-radius:999px;background:var(--surface-3);border:1px solid var(--border-strong);position:relative;cursor:pointer;transition:background .15s,border-color .15s;margin:0;flex:none}
input#pol-auction::after{content:"";position:absolute;top:2px;left:2px;width:13px;height:13px;border-radius:50%;background:var(--text-2);transition:transform .15s,background .15s}
input#pol-auction:checked{background:var(--primary-bg);border-color:var(--primary-bg)}
input#pol-auction:checked::after{transform:translateX(13px);background:var(--primary-fg)}
#pol-save{grid-row:3;grid-column:1/-1;height:30px;border-radius:8px;background:var(--surface-2);border:1px solid var(--border-strong);color:var(--text);font-size:12px;font-weight:600;transition:background .12s;margin-top:2px}
#pol-save:hover{background:var(--surface-3)}

/* ---------- list column ---------- */
.listcol{width:400px;flex:0 0 400px;border-right:1px solid var(--border);display:flex;flex-direction:column;min-height:0;min-width:0;background:var(--bg-list)}
.listhead{padding:16px 16px 12px;border-bottom:1px solid var(--border);display:flex;flex-direction:column;gap:12px;background:var(--bg-list);flex:none}
.listtitle{display:flex;align-items:center;gap:8px;min-height:26px}
.listtitle h2{margin:0;font-size:20px;font-weight:650;letter-spacing:-.026em;line-height:1.2;color:var(--text)}
.lcount{font-size:12.5px;color:var(--text-3);font-variant-numeric:tabular-nums;font-weight:550;padding-top:2px}
.rhint{margin-left:1px;text-transform:uppercase;letter-spacing:.08em}
.rhint[hidden]{display:none}
.chkall{margin-left:auto;display:inline-flex;align-items:center;cursor:pointer;padding:3px}
#tabs{display:flex;gap:6px;flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;margin:0 -2px;padding:0 2px}
#tabs::-webkit-scrollbar{display:none}
.tab{-webkit-appearance:none;appearance:none;flex:none;font-size:12.5px;font-weight:550;height:30px;padding:0 13px;border-radius:999px;border:1px solid transparent;cursor:pointer;color:var(--text-2);background:transparent;transition:background .12s,color .12s,border-color .12s;white-space:nowrap}
.tab:hover{color:var(--text);background:var(--hover)}
.tab.sel{background:var(--surface-3);color:var(--text);border-color:var(--border);font-weight:600}
.chk{-webkit-appearance:none;appearance:none;width:15px;height:15px;flex:0 0 15px;border:1.5px solid var(--chk);border-radius:5px;background:transparent;cursor:pointer;position:relative;margin:0;transition:border-color .12s,background .12s;display:inline-block;vertical-align:middle}
.chk:hover{border-color:var(--text-3)}
.chk:checked{background:var(--text);border-color:var(--text)}
.chk:checked::after{content:"";position:absolute;left:4px;top:1px;width:3.5px;height:7.5px;border:solid var(--bg);border-width:0 1.8px 1.8px 0;transform:rotate(42deg)}
.bulkbar{display:none;align-items:center;flex-wrap:wrap;gap:6px;padding:8px 14px;border-bottom:1px solid var(--border);background:var(--surface-2);font-size:12px;color:var(--text-2);flex:none}
.bulkbar.on{display:flex}
#bulkcount{font-weight:600;color:var(--text);margin-right:auto;white-space:nowrap;font-variant-numeric:tabular-nums}
.bulkbar button{-webkit-appearance:none;appearance:none;background:var(--surface);border:1px solid var(--border-strong);border-radius:999px;height:26px;padding:0 10px;font-size:11.5px;font-weight:550;color:var(--text-2);cursor:pointer;transition:background .12s,color .12s;white-space:nowrap}
.bulkbar button:hover{background:var(--hover-2);color:var(--text)}
#list{overflow-y:auto;overflow-x:hidden;flex:1;min-height:0}
.row{display:flex;align-items:flex-start;gap:11px;padding:13px 14px;border-bottom:1px solid var(--border-faint);cursor:pointer;position:relative;transition:background .12s}
.row:hover{background:var(--hover)}
.row.unread{background:var(--row-unread)}
.row.unread:hover{background:var(--hover)}
.row.sel,.row.sel:hover{background:var(--sel)}
.row.sel::before{content:"";position:absolute;left:0;top:10px;bottom:10px;width:3px;border-radius:0 3px 3px 0;background:var(--text)}
.row .chk{margin-top:2px}
.row:hover .chk{border-color:var(--text-3)}
.avatar{width:36px;height:36px;flex:0 0 36px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:11.5px;font-weight:650;color:var(--avatar-fg);background:linear-gradient(180deg,var(--avatar-a),var(--avatar-b));border:1px solid var(--avatar-border);letter-spacing:.02em;user-select:none}
.avatar.av-1{background:linear-gradient(180deg,var(--av1-a),var(--av1-b));color:var(--av1-fg)}
.avatar.av-2{background:linear-gradient(180deg,var(--av2-a),var(--av2-b));color:var(--av2-fg)}
.row.unread .avatar{box-shadow:0 0 0 1.5px var(--border-strong)}
.rowmain{flex:1;min-width:0}
.rowline1{display:flex;align-items:center;gap:6px;min-width:0;height:22px}
.sender{flex:1;min-width:0;font-size:13.5px;font-weight:550;color:var(--text-2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;letter-spacing:-.005em}
.row.unread .sender{color:var(--text);font-weight:650}
.row.unread .sender::before{content:"";display:inline-block;width:6px;height:6px;border-radius:50%;background:var(--text);margin-right:6px;vertical-align:1.5px}
.rt{display:inline-flex;align-items:center;gap:1px;flex:none;margin-right:-4px}
.time{font-size:11.5px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums;font-weight:500}
.star{-webkit-appearance:none;appearance:none;display:inline-flex;align-items:center;justify-content:center;width:22px;height:22px;padding:0;border:0;border-radius:6px;background:transparent;color:var(--text-3);opacity:.62;cursor:pointer;transition:opacity .12s,color .12s,background .12s}
html[data-theme="light"] .star{opacity:.75}
.row:hover .star,.row.sel .star,.row:focus-within .star,.star.on{opacity:1}
.star:hover{color:var(--text);background:var(--hover-2)}
.star.on{color:var(--text)}
.subj{font-size:13.5px;font-weight:550;color:var(--text);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px;letter-spacing:-.006em;line-height:1.4}
.row.unread .subj{font-weight:650}
.snip{font-size:12.5px;color:var(--text-3);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px;line-height:1.45}
.row.unread .snip{color:var(--text-2)}
.snip mark{background:transparent;color:var(--text);font-weight:650}
.rowflags{margin-top:8px;display:flex;gap:5px;flex-wrap:wrap;align-items:center}
.badge{display:inline-flex;align-items:center;gap:4px;font-size:9.5px;font-weight:650;line-height:1;padding:4px 6px;border-radius:5px;letter-spacing:.06em;text-transform:uppercase;white-space:nowrap;background:var(--badge-bg);color:var(--text-2)}
.b-ok{background:var(--badge-strong);color:var(--text)}
.b-warn{background:transparent;color:var(--text-2);box-shadow:inset 0 0 0 1px var(--border-strong)}
.b-bad{background:transparent;color:var(--text);box-shadow:inset 0 0 0 1px var(--border-strong)}
.b-mut{background:transparent;color:var(--text-3);box-shadow:inset 0 0 0 1px var(--border)}
.b-quiet{background:transparent;color:var(--text-3);padding-left:1px;padding-right:1px;letter-spacing:.07em}
.badge .ico{font-size:10px;line-height:1;font-variant-emoji:text}
.flag{display:inline-flex;align-items:center;gap:4px;font-size:9.5px;font-weight:650;line-height:1;padding:4px 6px;border-radius:5px;background:transparent;box-shadow:inset 0 0 0 1px var(--border);color:var(--text-3);font-family:var(--mono);letter-spacing:.02em;white-space:nowrap;text-transform:uppercase}
.dpill{font-variant-numeric:tabular-nums}
.dpill .dkim{display:inline-flex;align-items:center;gap:2px;margin-left:2px;padding-left:5px;border-left:1px solid var(--border-strong);font-size:8.5px;letter-spacing:.07em;opacity:.9}
.dpill .dkim svg{width:8px;height:8px;opacity:.85}

/* ---------- reading pane ---------- */
.pane{flex:1;min-width:0;overflow-y:auto;overflow-x:hidden;background:var(--bg);background-image:radial-gradient(900px 260px at 50% -150px,var(--pane-glow),transparent 72%)}
.pane-inner{max-width:880px;margin:0 auto;padding:16px 36px 72px}
.ptool{display:flex;align-items:center;gap:2px;padding:0 0 14px;margin-bottom:24px;border-bottom:1px solid var(--border);flex-wrap:wrap;min-height:44px}
.iconbtn{-webkit-appearance:none;appearance:none;display:inline-flex;align-items:center;gap:6px;background:transparent;border:0;border-radius:9px;height:32px;padding:0 10px;cursor:pointer;color:var(--text-2);font-size:12.5px;font-weight:550;transition:background .12s,color .12s;white-space:nowrap}
.iconbtn svg{opacity:.85}
.iconbtn:hover{background:var(--hover-2);color:var(--text)}
.iconbtn:hover svg{opacity:1}
.iconbtn:active{transform:scale(.97)}
.iconbtn:disabled{opacity:.35;cursor:not-allowed}
#b-back{width:32px;padding:0;justify-content:center;margin-right:6px}
#b-star.on{color:var(--text)}
#b-star.on svg{opacity:1}
.pright{display:inline-flex;align-items:center;gap:4px;margin-left:auto;color:var(--text-3)}
.pright svg{opacity:.7}
select{background:var(--surface);border:1px solid var(--border);border-radius:9px;height:32px;padding:0 8px 0 10px;color:var(--text-2);font-size:12px;font-weight:550;cursor:pointer;transition:border-color .12s,color .12s;max-width:100%}
select:hover{border-color:var(--border-strong);color:var(--text)}
.psubject{font-size:25px;font-weight:650;letter-spacing:-.028em;line-height:1.2;margin:0 0 18px;color:var(--text);overflow-wrap:anywhere}
.senderline{display:flex;gap:12px;align-items:center;margin-bottom:20px;min-width:0}
.senderline .avatar{width:40px;height:40px;flex:0 0 40px;font-size:13px}
.senderline .sinfo{min-width:0;flex:1}
.senderline .who{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:14px;font-weight:650;color:var(--text);letter-spacing:-.01em;line-height:1.35}
.senderline .meta{font-size:12.5px;color:var(--text-3);margin-top:3px;overflow-wrap:anywhere;line-height:1.55;font-variant-numeric:tabular-nums}
.senderline .meta .badge{vertical-align:1px}
.senderline .time{margin-left:auto;align-self:flex-start;padding-top:4px;font-size:12px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:18px 20px;margin-bottom:12px;min-width:0}
.card h3{margin:0 0 12px;font-size:10.5px;font-weight:650;color:var(--text-3);text-transform:uppercase;letter-spacing:.09em}
.msg{font-size:12.5px;color:var(--text-2);margin-top:10px;line-height:1.55}
.msgcard{padding:18px 22px 20px}
.mhead{display:flex;align-items:center;gap:9px;margin-bottom:12px;min-width:0}
.mhead .avatar{width:26px;height:26px;flex:0 0 26px;font-size:9.5px}
.mfrom{font-size:13px;font-weight:600;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;letter-spacing:-.005em}
.mtime{margin-left:auto;font-size:11.5px;color:var(--text-3);white-space:nowrap;font-variant-numeric:tabular-nums;flex:none}
.prose{white-space:pre-wrap;color:var(--text);font-size:14.5px;line-height:1.68;letter-spacing:-.003em;overflow-wrap:anywhere}
.prose.q{background:var(--surface-2);border:1px solid var(--border-strong);border-radius:10px;padding:13px 15px;font-size:13.5px;line-height:1.62}
.qnote{display:flex;align-items:center;gap:7px;margin-top:12px;font-size:12px;color:var(--text-2);font-weight:500;line-height:1.45}
.qnote svg{color:var(--text-3)}
/* ---------- sanitised HTML message body ---------- */
.prose.htmlbody{white-space:normal}
.htmlbody>*:first-child{margin-top:0}
.htmlbody>*:last-child{margin-bottom:0}
.htmlbody p{margin:0 0 12px}
.htmlbody h1,.htmlbody h2,.htmlbody h3,.htmlbody h4{margin:18px 0 8px;color:var(--text);font-weight:650;letter-spacing:-.015em;line-height:1.3}
.htmlbody h1{font-size:20px}
.htmlbody h2{font-size:17.5px}
.htmlbody h3{font-size:15.5px}
.htmlbody h4{font-size:14.5px}
.htmlbody a{color:var(--text);text-decoration:underline;text-underline-offset:2px;text-decoration-color:var(--border-strong)}
.htmlbody a:hover{text-decoration-color:var(--text)}
.htmlbody ul,.htmlbody ol{margin:0 0 12px;padding-left:22px}
.htmlbody li{margin:3px 0}
.htmlbody blockquote{margin:12px 0;padding:2px 0 2px 14px;border-left:3px solid var(--border-strong);color:var(--text-2)}
.htmlbody hr{border:0;border-top:1px solid var(--border);margin:16px 0}
.htmlbody code{font-family:var(--mono);font-size:.9em;background:var(--surface-2);border:1px solid var(--border);border-radius:5px;padding:1px 5px;color:var(--text-code);letter-spacing:0}
.htmlbody pre{background:var(--code-bg);border:1px solid var(--border);border-radius:10px;padding:12px 14px;overflow:auto;margin:0 0 12px;font-size:12px;line-height:1.6;font-family:var(--mono);color:var(--text-code);letter-spacing:0;white-space:pre}
.htmlbody pre code{background:transparent;border:0;border-radius:0;padding:0;font-size:inherit}
.htmlbody table{border-collapse:collapse;width:100%;max-width:100%;margin:0 0 12px;font-size:13.5px;display:block;overflow-x:auto}
.htmlbody th,.htmlbody td{border:1px solid var(--border);padding:7px 10px;text-align:left;vertical-align:top}
.htmlbody th{background:var(--surface-2);color:var(--text);font-weight:600}
.htmlbody td{color:var(--text-2)}
.htmlbody strong,.htmlbody b{color:var(--text);font-weight:650}
.atts{display:flex;flex-wrap:wrap;gap:6px;margin-top:14px}
.att{display:inline-flex;align-items:center;gap:6px;padding:6px 11px;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);color:var(--text-2);font-size:12px;text-decoration:none;transition:border-color .12s,color .12s;max-width:100%}
.att:hover{color:var(--text);border-color:var(--border-strong)}
.att .attname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.att span{color:var(--text-3);font-variant-numeric:tabular-nums;flex:none}
.msgsep{display:flex;align-items:center;gap:12px;margin:18px 2px;font-size:10px;font-weight:650;letter-spacing:.1em;text-transform:uppercase;color:var(--text-3);line-height:1}
.msgsep::before,.msgsep::after{content:"";flex:1;height:1px;background:var(--border)}
pre{background:var(--code-bg);border:1px solid var(--border);border-radius:10px;padding:14px 16px;overflow:auto;font-size:12px;margin:0;font-family:var(--mono);color:var(--text-code);line-height:1.65;letter-spacing:0;tab-size:2}
.mono{font-family:var(--mono);font-size:11.5px;overflow-wrap:anywhere;color:var(--text);letter-spacing:0}
.cardhead{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;min-width:0}
.cardhead h3{margin:0}
.cmdchip{font-family:var(--mono);font-size:11px;color:var(--text-2);background:var(--surface-2);border:1px solid var(--border);border-radius:999px;padding:4px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:62%;letter-spacing:0}
.cap{display:flex;flex-wrap:wrap;align-items:center;gap:6px 20px;margin-top:14px;font-size:12px;color:var(--text-3);line-height:1.6}
.capitem{display:inline-flex;align-items:baseline;gap:6px;min-width:0}
.caplab{font-size:10px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;color:var(--text-3)}
.cap .mono{color:var(--text-2)}
.vcard .vmsg{display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12.5px;color:var(--text-2);line-height:1.55}
.splitview{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px}
.keybox{border:1px solid var(--border);border-radius:11px;padding:12px 14px;background:var(--bg);min-width:0}
.keybox.old{box-shadow:inset 3px 0 0 var(--border-strong)}
.keybox.new{box-shadow:inset 3px 0 0 var(--text-2)}
.keybox h4{margin:0 0 6px;font-size:10px;text-transform:uppercase;letter-spacing:.09em;color:var(--text-3);font-weight:650}
.keybox .who{font-size:13px;font-weight:600;color:var(--text);margin-bottom:4px;overflow-wrap:anywhere}
.keybox .fp{font-family:var(--mono);font-size:11px;word-break:break-all;color:var(--text-2);line-height:1.55;letter-spacing:0}
.vactions{display:flex;gap:8px;margin-top:14px;flex-wrap:wrap}
.actions{display:flex;gap:8px;margin-top:16px;flex-wrap:wrap;align-items:center}
.actions button,.vactions button,.cfoot button{-webkit-appearance:none;appearance:none;display:inline-flex;align-items:center;justify-content:center;gap:7px;height:36px;padding:0 16px;border-radius:10px;background:transparent;border:1px solid var(--border-strong);color:var(--text);font-size:12.5px;font-weight:600;letter-spacing:-.003em;cursor:pointer;transition:background .12s,border-color .12s,color .12s,transform .08s;white-space:nowrap}
.actions button:hover,.vactions button:hover,.cfoot button:hover{background:var(--hover-2)}
.actions button:active,.vactions button:active,.cfoot button:active{transform:scale(.98)}
.actions button.primary,.vactions button.primary,.cfoot button.primary{background:var(--primary-bg);color:var(--primary-fg);border-color:transparent;box-shadow:var(--shadow-btn)}
.actions button.primary:hover,.vactions button.primary:hover,.cfoot button.primary:hover{background:var(--primary-hover)}
.actions button.danger{color:var(--text-2);border-color:var(--border);background:transparent}
.actions button.danger:hover{color:var(--text);border-color:var(--border-strong);background:var(--hover)}
.actions button:disabled,.vactions button:disabled,.cfoot button:disabled{opacity:.34;cursor:not-allowed;transform:none}
.actions input[type=number]{height:36px;width:112px;background:var(--surface-2);border:1px solid var(--border-strong);border-radius:10px;padding:0 11px;color:var(--text);font-size:12.5px;outline:none;font-variant-numeric:tabular-nums}
.actions select{height:36px;border-radius:10px;background:var(--surface-2);max-width:100%}
.triline{display:flex;align-items:center;gap:7px;flex-wrap:wrap;font-size:12px;color:var(--text-3);margin:4px 2px 18px;line-height:1.5}
.triline b{color:var(--text-2);font-weight:600}
.triline .tlab{display:inline-flex;align-items:center;gap:5px;font-size:10.5px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;color:var(--text-3)}
.triline .tlab svg{color:var(--text-3)}
.tsep{color:var(--text-3);opacity:.6}
.fold{border:1px solid var(--border);border-radius:12px;background:var(--surface);margin-bottom:12px;overflow:hidden}
.fold>summary{display:flex;align-items:center;gap:9px;padding:12px 16px;cursor:pointer;list-style:none;user-select:none;color:var(--text-2);font-size:12.5px;min-height:46px;transition:background .12s}
.fold>summary::-webkit-details-marker{display:none}
.fold>summary:hover{color:var(--text);background:var(--hover)}
.fold .fold-caret{display:inline-flex;transition:transform .18s ease;color:var(--text-3);transform:rotate(-90deg)}
.fold[open] .fold-caret{transform:rotate(0deg)}
.fold .fold-t{font-weight:600;white-space:nowrap;color:var(--text)}
.fold .fold-s{color:var(--text-3);font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;min-width:0}
.fold[open]>summary{border-bottom:1px solid var(--border)}
.fold .card{border:0;border-radius:0;margin:0;background:transparent;padding:16px 18px}
.fold .card+.card{border-top:1px solid var(--border)}
.swleg{font-size:12.5px;color:var(--text-2);margin-top:8px;border-left:2px solid var(--border-strong);padding-left:11px;line-height:1.55}
.swleg b{color:var(--text)}
.empty{color:var(--text-3);padding:72px 24px;text-align:center;font-size:13px;line-height:1.6}
.empty-ic{width:48px;height:48px;border-radius:14px;margin:0 auto 16px;display:flex;align-items:center;justify-content:center;background:var(--surface);border:1px solid var(--border);color:var(--text-2);box-shadow:var(--shadow-sm)}
.empty-t{font-size:15px;font-weight:650;color:var(--text);letter-spacing:-.015em;margin-bottom:5px}
.empty-s{font-size:12.5px;color:var(--text-3);max-width:290px;margin:0 auto}
.empty-keys{display:flex;flex-wrap:wrap;justify-content:center;gap:8px 14px;margin-top:24px;font-size:11.5px;color:var(--text-3)}
.empty-keys span{display:inline-flex;align-items:center;gap:4px}

/* ---------- toast ---------- */
.toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%);background:var(--toast-bg);border:1px solid var(--toast-border);padding:10px 16px;border-radius:999px;font-size:12.5px;font-weight:550;color:var(--toast-fg);box-shadow:var(--shadow);display:none;z-index:60;white-space:nowrap;max-width:calc(100vw - 32px);overflow:hidden;text-overflow:ellipsis;animation:toastin .18s ease}
.toast button{-webkit-appearance:none;appearance:none;margin-left:10px;height:24px;padding:0 10px;border-radius:999px;border:1px solid rgba(255,255,255,.25);background:rgba(255,255,255,.1);color:inherit;font-size:11.5px;font-weight:600;cursor:pointer}
.toast button:hover{background:rgba(255,255,255,.18)}
@keyframes toastin{from{opacity:0;transform:translate(-50%,6px)}to{opacity:1;transform:translate(-50%,0)}}

/* ---------- compose ---------- */
.overlay{position:fixed;inset:0;background:rgba(0,0,0,.52);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px);display:none;align-items:flex-end;justify-content:flex-end;z-index:40;padding:24px}
.overlay.open{display:flex}
html[data-theme="light"] .overlay{background:rgba(24,24,28,.26)}
.composer{width:min(620px,100%);background:var(--surface);border:1px solid var(--border-strong);border-radius:16px;box-shadow:var(--shadow);overflow:hidden;animation:compin .22s cubic-bezier(.2,.8,.2,1)}
@keyframes compin{from{opacity:0;transform:translateY(16px) scale(.98)}to{opacity:1;transform:none}}
.composer header{display:flex;justify-content:space-between;align-items:center;padding:12px 12px 12px 20px;border-bottom:1px solid var(--border);font-weight:650;font-size:13.5px;background:var(--surface);letter-spacing:-.005em}
.ctitle{display:inline-flex;align-items:center;gap:9px}
.ctitle svg{opacity:.8}
.ctitle .cdot{width:7px;height:7px;border-radius:50%;background:var(--text)}
.cclose{-webkit-appearance:none;appearance:none;display:inline-flex;align-items:center;justify-content:center;width:30px;height:30px;border-radius:8px;border:0;background:transparent;color:var(--text-3);cursor:pointer;transition:background .12s,color .12s}
.cclose:hover{background:var(--hover-2);color:var(--text)}
.composer .fields{padding:2px 20px 0}
.frow{display:flex;align-items:flex-start;gap:12px;border-bottom:1px solid var(--border);padding:11px 0;transition:border-color .12s}
.frow label{flex:0 0 54px;font-size:12px;color:var(--text-3);font-weight:550;padding-top:1px;transition:color .12s}
.frow:focus-within{border-bottom-color:var(--text-3)}
.frow:focus-within label{color:var(--text)}
.composer .frow input,.composer .frow textarea{flex:1;min-width:0;width:100%;background:transparent;border:0;outline:none;color:var(--text);padding:0;font-size:13.5px;line-height:1.55}
.composer .frow input::placeholder,.composer .frow textarea::placeholder{color:var(--text-3)}
.fbody{border-bottom:0;padding-bottom:4px}
.composer textarea{min-height:136px;line-height:1.62;resize:none}
.fatt{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:11px 0 12px;border-top:1px solid var(--border-faint);margin-top:2px}
.attbtn{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 11px;border-radius:999px;border:1px solid var(--border-strong);font-size:11.5px;font-weight:550;color:var(--text-2);cursor:pointer;transition:background .12s,color .12s;white-space:nowrap}
.attbtn:hover{background:var(--hover-2);color:var(--text)}
.attbtn input{display:none}
.attflag{background:var(--surface-2);box-shadow:inset 0 0 0 1px var(--border);color:var(--text-2);font-family:var(--font);font-size:11.5px;letter-spacing:0;padding:5px 10px;border-radius:999px;text-transform:none}
.cfoot{display:flex;align-items:center;gap:8px;padding:12px 20px;border-top:1px solid var(--border);background:var(--surface)}
.chint{margin-left:auto;font-size:11.5px;color:var(--text-3);display:inline-flex;align-items:center;gap:5px}
footer{display:none}

/* ---------- responsive ---------- */
@media (max-width:1220px){.chip{display:none}}
@media (max-width:1180px){.sidebar{width:232px;flex-basis:232px}.listcol{width:380px;flex-basis:380px}}
@media (max-width:980px){
  body{overflow-x:hidden}
  .topbar{display:flex;gap:8px;padding:0 10px}
  .tb-left{gap:4px;min-width:0}
  .search{margin:0;max-width:none;min-width:0;flex:1 1 auto;height:34px}
  .searchkbd{display:none}
  .sidebar{position:fixed;left:0;top:var(--top);bottom:0;width:276px;flex-basis:276px;z-index:30;box-shadow:0 24px 60px rgba(0,0,0,.55);border-right:1px solid var(--border-strong)}
  .sidebar.collapsed{display:none}
  .listcol{width:100%;flex:1 1 auto;min-width:0;border-right:0}
  .pane{display:none}
  .layout.thread-open .listcol{display:none}
  .layout.thread-open .pane{display:block;flex:1;min-width:0;overflow-x:hidden}
  .pane-inner{padding:8px 16px 44px;max-width:100%;min-width:0}
  .psubject{font-size:21px;letter-spacing:-.022em;margin-bottom:14px}
  .ptool{gap:2px;margin-bottom:16px;padding-bottom:10px}
  .ptool .pright{margin-left:auto}
  .iconbtn{padding:0 8px;font-size:12px;height:32px}
  .senderline{flex-wrap:wrap;gap:10px}
  .senderline .sinfo{min-width:0;flex:1 1 160px}
  .senderline .time{margin-left:0;white-space:normal;align-self:center;padding-top:0}
  .senderline .meta{overflow-wrap:anywhere;word-break:break-word}
  .card{padding:16px 16px;min-width:0}
  .msgcard{padding:14px 16px 16px}
  .mhead{flex-wrap:wrap;row-gap:4px}
  .mfrom{white-space:normal;overflow-wrap:anywhere}
  pre{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;font-size:11.5px;padding:12px 13px}
  .keybox{overflow-wrap:anywhere}
  .splitview{grid-template-columns:1fr}
  .toast{bottom:16px}
  .overlay{padding:0}
  .composer{width:100%;border-radius:16px 16px 0 0;border-left:0;border-right:0;border-bottom:0}
  .composer .fields{padding:2px 16px 0}
  .cfoot{padding:12px 16px}
  .frow label{flex-basis:46px}
  .chint{display:none}
  .empty{padding:48px 20px}
  .empty-keys{gap:6px 10px}
  .row{padding:13px 14px;gap:10px}
  .star{opacity:.8}
}
@media (max-width:560px){.brand .word{display:none}.iconbtn .blab{display:none}.iconbtn{width:32px;padding:0;justify-content:center}.ptool .pright{margin-left:auto}.tab{padding:0 10px;font-size:12px;height:28px}#tabs{gap:4px}.listhead{padding:14px 16px 11px}.topright{gap:3px}.me{margin-left:1px}.themebtn{margin-left:0}}
@media (prefers-reduced-motion: reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<!-- Icon paths: Phosphor Icons (MIT) — phosphoricons.com / github.com/phosphor-icons/core, vendored inline; no external font or CDN. -->
<div class="topbar">
  <div class="tb-left">
    <button class="hamburger" id="burger" title="Toggle sidebar" aria-label="Toggle sidebar"><svg width="18" height="18" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,128a8,8,0,0,1-8,8H40a8,8,0,0,1,0-16H216A8,8,0,0,1,224,128ZM40,72H216a8,8,0,0,0,0-16H40a8,8,0,0,0,0,16ZM216,184H40a8,8,0,0,0,0,16H216a8,8,0,0,0,0-16Z"/></svg></button>
    <div class="brand"><span class="mark"><svg width="15" height="15" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,48H32a8,8,0,0,0-8,8V192a16,16,0,0,0,16,16H216a16,16,0,0,0,16-16V56A8,8,0,0,0,224,48ZM203.43,64,128,133.15,52.57,64ZM216,192H40V74.19l82.59,75.71a8,8,0,0,0,10.82,0L216,74.19V192Z"/></svg></span><span class="word">Machine Mail</span></div>
  </div>
  <div class="search" role="search"><svg width="15" height="15" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M229.66,218.34l-50.07-50.06a88.11,88.11,0,1,0-11.31,11.31l50.06,50.07a8,8,0,0,0,11.32-11.32ZM40,112a72,72,0,1,1,72,72A72.08,72.08,0,0,1,40,112Z"/></svg><input id="q" placeholder="Search mail" aria-label="Search"/><kbd class="searchkbd">⌘K</kbd></div>
  <div class="topright">
    <span class="chip" title="Machine-verified senders"><svg width="13" height="13" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M208,40H48A16,16,0,0,0,32,56v56c0,52.72,25.52,84.67,46.93,102.19,23.06,18.86,46,25.26,47,25.53a8,8,0,0,0,4.2,0c1-.27,23.91-6.67,47-25.53C198.48,196.67,224,164.72,224,112V56A16,16,0,0,0,208,40Zm0,72c0,37.07-13.66,67.16-40.6,89.42A129.3,129.3,0,0,1,128,223.62a128.25,128.25,0,0,1-38.92-21.81C61.82,179.51,48,149.3,48,112l0-56,160,0ZM82.34,141.66a8,8,0,0,1,11.32-11.32L112,148.69l50.34-50.35a8,8,0,0,1,11.32,11.32l-56,56a8,8,0,0,1-11.32,0Z"/></svg><span>Verified</span><b id="c-verified">0</b></span>
    <span class="chip" title="Quarantined senders"><svg width="13" height="13" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M120,136V96a8,8,0,0,1,16,0v40a8,8,0,0,1-16,0Zm8,48a12,12,0,1,0-12-12A12,12,0,0,0,128,184ZM224,56v56c0,52.72-25.52,84.67-46.93,102.19-23.06,18.86-46,25.27-47,25.53a8,8,0,0,1-4.2,0c-1-.26-23.91-6.67-47-25.53C57.52,196.67,32,164.72,32,112V56A16,16,0,0,1,48,40H208A16,16,0,0,1,224,56Zm-16,0L48,56l0,56c0,37.3,13.82,67.51,41.07,89.81A128.25,128.25,0,0,0,128,223.62a129.3,129.3,0,0,0,39.41-22.2C194.34,179.16,208,149.07,208,112Z"/></svg><span>Quarantined</span><b id="c-quar">0</b></span>
    <span class="chip" title="Sats slashed from forfeited bonds"><svg width="13" height="13" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M215.79,118.17a8,8,0,0,0-5-5.66L153.18,90.9l14.66-73.33a8,8,0,0,0-13.69-7l-112,120a8,8,0,0,0,3,13l57.63,21.61L88.16,238.43a8,8,0,0,0,13.69,7l112-120A8,8,0,0,0,215.79,118.17ZM109.37,214l10.47-52.38a8,8,0,0,0-5-9.06L62,132.71l84.62-90.66L136.16,94.43a8,8,0,0,0,5,9.06l52.8,19.8Z"/></svg><span>Sats slashed</span><b id="c-slash">0</b></span>
    <button class="themebtn" id="themebtn" title="Toggle light / dark" aria-label="Toggle theme"><svg class="ico-sun" width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M120,40V16a8,8,0,0,1,16,0V40a8,8,0,0,1-16,0Zm72,88a64,64,0,1,1-64-64A64.07,64.07,0,0,1,192,128Zm-16,0a48,48,0,1,0-48,48A48.05,48.05,0,0,0,176,128ZM58.34,69.66A8,8,0,0,0,69.66,58.34l-16-16A8,8,0,0,0,42.34,53.66Zm0,116.68-16,16a8,8,0,0,0,11.32,11.32l16-16a8,8,0,0,0-11.32-11.32ZM192,72a8,8,0,0,0,5.66-2.34l16-16a8,8,0,0,0-11.32-11.32l-16,16A8,8,0,0,0,192,72Zm5.66,114.34a8,8,0,0,0-11.32,11.32l16,16a8,8,0,0,0,11.32-11.32ZM48,128a8,8,0,0,0-8-8H16a8,8,0,0,0,0,16H40A8,8,0,0,0,48,128Zm80,80a8,8,0,0,0-8,8v24a8,8,0,0,0,16,0V216A8,8,0,0,0,128,208Zm112-88H216a8,8,0,0,0,0,16h24a8,8,0,0,0,0-16Z"/></svg><svg class="ico-moon" width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M233.54,142.23a8,8,0,0,0-8-2,88.08,88.08,0,0,1-109.8-109.8,8,8,0,0,0-10-10,104.84,104.84,0,0,0-52.91,37A104,104,0,0,0,136,224a103.09,103.09,0,0,0,62.52-20.88,104.84,104.84,0,0,0,37-52.91A8,8,0,0,0,233.54,142.23ZM188.9,190.34A88,88,0,0,1,65.66,67.11a89,89,0,0,1,31.4-26A106,106,0,0,0,96,56,104.11,104.11,0,0,0,200,160a106,106,0,0,0,14.92-1.06A89,89,0,0,1,188.9,190.34Z"/></svg></button>
    <button class="themebtn signoutbtn" id="signoutbtn" type="button" title="Sign out" aria-label="Sign out" style="display:none">Sign out</button>
    <div class="me" title="laptop@dirgha.mail">OP</div>
  </div>
</div>
<div class="layout" id="layout">
  <aside class="sidebar" id="sidebar">
    <button class="compose" id="btn-compose"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.31,73.37,182.63,28.68a16,16,0,0,0-22.63,0L36.69,152A15.86,15.86,0,0,0,32,163.31V208a16,16,0,0,0,16,16H92.69A15.86,15.86,0,0,0,104,219.31L227.31,96a16,16,0,0,0,0-22.63ZM92.69,208H48V163.31l88-88L180.69,120ZM192,108.68,147.31,64l24-24L216,84.68Z"/></svg>Compose</button>
    <div class="side-title">Mailboxes</div>
    <nav class="navlist" aria-label="Mailboxes">
      <div class="nav sel" data-f="inbox" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M208,32H48A16,16,0,0,0,32,48V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V48A16,16,0,0,0,208,32Zm0,16V152h-28.7A15.86,15.86,0,0,0,168,156.69L148.69,176H107.31L88,156.69A15.86,15.86,0,0,0,76.69,152H48V48Zm0,160H48V168H76.69L96,187.31A15.86,15.86,0,0,0,107.31,192h41.38A15.86,15.86,0,0,0,160,187.31L179.31,168H208v40Z"/></svg><span>Inbox</span><span class="count" id="n-inbox"></span></div>
      <div class="nav" data-f="priority" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M205.66,117.66a8,8,0,0,1-11.32,0L136,59.31V216a8,8,0,0,1-16,0V59.31L61.66,117.66a8,8,0,0,1-11.32-11.32l72-72a8,8,0,0,1,11.32,0l72,72A8,8,0,0,1,205.66,117.66Z"/></svg><span>Priority</span><span class="count" id="n-priority"></span></div>
      <div class="nav" data-f="starred" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M239.18,97.26A16.38,16.38,0,0,0,224.92,86l-59-4.76L143.14,26.15a16.36,16.36,0,0,0-30.27,0L90.11,81.23,31.08,86a16.46,16.46,0,0,0-9.37,28.86l45,38.83L53,211.75a16.38,16.38,0,0,0,24.5,17.82L128,198.49l50.53,31.08A16.4,16.4,0,0,0,203,211.75l-13.76-58.07,45-38.83A16.43,16.43,0,0,0,239.18,97.26Zm-15.34,5.47-48.7,42a8,8,0,0,0-2.56,7.91l14.88,62.8a.37.37,0,0,1-.17.48c-.18.14-.23.11-.38,0l-54.72-33.65a8,8,0,0,0-8.38,0L69.09,215.94c-.15.09-.19.12-.38,0a.37.37,0,0,1-.17-.48l14.88-62.8a8,8,0,0,0-2.56-7.91l-48.7-42c-.12-.1-.23-.19-.13-.5s.18-.27.33-.29l63.92-5.16A8,8,0,0,0,103,91.86l24.62-59.61c.08-.17.11-.25.35-.25s.27.08.35.25L153,91.86a8,8,0,0,0,6.75,4.92l63.92,5.16c.15,0,.24,0,.33.29S224,102.63,223.84,102.73Z"/></svg><span>Starred</span><span class="count" id="n-starred"></span></div>
      <div class="nav" data-f="needs_review" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M42.76,50A8,8,0,0,0,40,56V224a8,8,0,0,0,16,0V179.77c26.79-21.16,49.87-9.75,76.45,3.41,16.4,8.11,34.06,16.85,53,16.85,13.93,0,28.54-4.75,43.82-18a8,8,0,0,0,2.76-6V56A8,8,0,0,0,218.76,50c-28,24.23-51.72,12.49-79.21-1.12C111.07,34.76,78.78,18.79,42.76,50ZM216,172.25c-26.79,21.16-49.87,9.74-76.45-3.41-25-12.35-52.81-26.13-83.55-8.4V59.79c26.79-21.16,49.87-9.75,76.45,3.4,25,12.35,52.82,26.13,83.55,8.4Z"/></svg><span>Needs review</span><span class="count" id="n-review"></span></div>
      <div class="nav" data-f="quarantined" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M120,136V96a8,8,0,0,1,16,0v40a8,8,0,0,1-16,0Zm8,48a12,12,0,1,0-12-12A12,12,0,0,0,128,184ZM224,56v56c0,52.72-25.52,84.67-46.93,102.19-23.06,18.86-46,25.27-47,25.53a8,8,0,0,1-4.2,0c-1-.26-23.91-6.67-47-25.53C57.52,196.67,32,164.72,32,112V56A16,16,0,0,1,48,40H208A16,16,0,0,1,224,56Zm-16,0L48,56l0,56c0,37.3,13.82,67.51,41.07,89.81A128.25,128.25,0,0,0,128,223.62a129.3,129.3,0,0,0,39.41-22.2C194.34,179.16,208,149.07,208,112Z"/></svg><span>Quarantined</span><span class="count" id="n-quar"></span></div>
      <div class="nav" data-f="sent" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.32,28.68a16,16,0,0,0-15.66-4.08l-.15,0L19.57,82.84a16,16,0,0,0-2.49,29.8L102,154l41.3,84.87A15.86,15.86,0,0,0,157.74,248q.69,0,1.38-.06a15.88,15.88,0,0,0,14-11.51l58.2-191.94c0-.05,0-.1,0-.15A16,16,0,0,0,227.32,28.68ZM157.83,231.85l-.05.14,0-.07-40.06-82.3,48-48a8,8,0,0,0-11.31-11.31l-48,48L24.08,98.25l-.07,0,.14,0L216,40Z"/></svg><span>Sent</span><span class="count" id="n-sent"></span></div>
      <div class="nav" data-f="archive" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M224,48H32A16,16,0,0,0,16,64V88a16,16,0,0,0,16,16v88a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V104a16,16,0,0,0,16-16V64A16,16,0,0,0,224,48ZM208,192H48V104H208ZM224,88H32V64H224V88ZM96,136a8,8,0,0,1,8-8h48a8,8,0,0,1,0,16H104A8,8,0,0,1,96,136Z"/></svg><span>Archive</span><span class="count" id="n-archive"></span></div>
      <div class="nav" data-f="trash" role="button" tabindex="0"><svg width="16" height="16" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M216,48H176V40a24,24,0,0,0-24-24H104A24,24,0,0,0,80,40v8H40a8,8,0,0,0,0,16h8V208a16,16,0,0,0,16,16H192a16,16,0,0,0,16-16V64h8a8,8,0,0,0,0-16ZM96,40a8,8,0,0,1,8-8h48a8,8,0,0,1,8,8v8H96Zm96,168H64V64H192ZM112,104v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Zm48,0v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Z"/></svg><span>Trash</span><span class="count" id="n-trash"></span></div>
    </nav>
    <div class="side-title">Avatars</div>
    <div id="avatars" class="avlist"></div>
    <div class="side-title">Paid inbox</div>
    <div class="sideform" aria-label="Paid inbox policy">
      <label class="polf"><span>Reserve</span><span class="polbox"><input id="pol-price" type="number" min="0" value="100" aria-label="Reserve price in sats"/><em>sats</em></span></label>
      <label class="polf polcheck"><span>Auction</span><input id="pol-auction" type="checkbox" checked aria-label="Auction enabled"/></label>
      <label class="polf"><span>Slots</span><span class="polbox"><input id="pol-slots" type="number" min="1" value="3" aria-label="Auction slots"/></span></label>
      <button id="pol-save" type="button">Save policy</button>
    </div>
  </aside>
  <section class="listcol">
    <div class="listhead">
      <div class="listtitle"><h2 id="list-title">Inbox</h2><span class="lcount" id="list-count"></span><span class="flag rhint" id="search-hint" hidden title="Ranked by full-text relevance">Ranked</span><label class="chkall" title="Select all"><input type="checkbox" class="chk" id="chk-all" title="Select all" aria-label="Select all"/></label></div>
      <div id="tabs"></div>
    </div>
    <div class="bulkbar" id="bulkbar"><span id="bulkcount"></span><button id="bulk-approve" type="button">Approve</button><button id="bulk-archive" type="button">Archive</button><button id="bulk-trash" type="button">Trash</button><button id="bulk-star" type="button">Star</button><button id="bulk-clear" type="button">Clear</button></div>
    <div id="list"></div>
  </section>
  <section class="pane" id="pane"><div class="pane-inner"><div class="empty"><div class="empty-ic"><svg width="18" height="18" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M228.44,89.34l-96-64a8,8,0,0,0-8.88,0l-96,64A8,8,0,0,0,24,96V200a16,16,0,0,0,16,16H216a16,16,0,0,0,16-16V96A8,8,0,0,0,228.44,89.34ZM96.72,152,40,192V111.53Zm16.37,8h29.82l56.63,40H56.46Zm46.19-8L216,111.53V192ZM128,41.61l81.91,54.61-67,47.78H113.11l-67-47.78Z"/></svg></div><div class="empty-t">Select a conversation</div><div class="empty-s">Pick a message from the list, or move with the keyboard.</div><div class="empty-keys"><span><kbd>J</kbd><kbd>K</kbd> move</span><span><kbd>C</kbd> compose</span><span><kbd>A</kbd> approve</span><span><kbd>R</kbd> reject</span><span><kbd>S</kbd> slash</span><span><kbd>E</kbd> trash</span></div></div></div></section>
</div>
<footer id="legend"></footer>
<div class="overlay" id="compose-ov"><div class="composer" role="dialog" aria-modal="true" aria-label="Compose message">
<header><span class="ctitle"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.31,73.37,182.63,28.68a16,16,0,0,0-22.63,0L36.69,152A15.86,15.86,0,0,0,32,163.31V208a16,16,0,0,0,16,16H92.69A15.86,15.86,0,0,0,104,219.31L227.31,96a16,16,0,0,0,0-22.63ZM92.69,208H48V163.31l88-88L180.69,120ZM192,108.68,147.31,64l24-24L216,84.68Z"/></svg><span>New message</span></span><button type="button" class="cclose" id="c-close" aria-label="Close" title="Close"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M205.66,194.34a8,8,0,0,1-11.32,11.32L128,139.31,61.66,205.66a8,8,0,0,1-11.32-11.32L116.69,128,50.34,61.66A8,8,0,0,1,61.66,50.34L128,116.69l66.34-66.35a8,8,0,0,1,11.32,11.32L139.31,128Z"/></svg></button></header>
<div class="fields">
<div class="frow"><label for="c-to">To</label><input id="c-to" placeholder="Recipients (e.g. cnc-01@dirgha.mail)"/></div>
<div class="frow"><label for="c-subj">Subject</label><input id="c-subj" placeholder="Subject"/></div>
<div class="frow fbody"><label for="c-body">Body</label><textarea id="c-body" placeholder="Write a message…"></textarea></div>
<div class="fatt"><label class="attbtn"><svg width="13" height="13" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M209.66,122.34a8,8,0,0,1,0,11.32l-82.05,82a56,56,0,0,1-79.2-79.21L147.67,35.73a40,40,0,1,1,56.61,56.55L105,193A24,24,0,1,1,71,159L154.3,74.38A8,8,0,1,1,165.7,85.6L82.39,170.31a8,8,0,1,0,11.27,11.36L192.93,81A24,24,0,1,0,159,47L59.76,147.68a40,40,0,1,0,56.53,56.62l82.06-82A8,8,0,0,1,209.66,122.34Z"/></svg>Attach files<input id="c-files" type="file" multiple/></label><div id="c-atts" style="display:flex;gap:6px;flex-wrap:wrap"></div></div>
</div>
<div class="cfoot"><button type="button" class="primary" id="c-send"><svg width="14" height="14" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="M227.32,28.68a16,16,0,0,0-15.66-4.08l-.15,0L19.57,82.84a16,16,0,0,0-2.49,29.8L102,154l41.3,84.87A15.86,15.86,0,0,0,157.74,248q.69,0,1.38-.06a15.88,15.88,0,0,0,14-11.51l58.2-191.94c0-.05,0-.1,0-.15A16,16,0,0,0,227.32,28.68ZM157.83,231.85l-.05.14,0-.07-40.06-82.3,48-48a8,8,0,0,0-11.31-11.31l-48,48L24.08,98.25l-.07,0,.14,0L216,40Z"/></svg>Send</button><button type="button" id="c-cancel">Discard</button><span class="chint"><kbd>Esc</kbd> to close</span></div>
</div></div>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
let STATE=null, SEL=null, FOLDER='inbox', QUERY='', REPLY_THREAD=null, PENDING_ATTS=[], SELECTED=new Set();
let SEARCH=null, SEARCHTOKEN=0, SEARCH_TIMER=null, SEARCH_ABORT=null;
const CSRF_META=document.querySelector('meta[name="csrf-token"]');
const CSRF=CSRF_META?(CSRF_META.getAttribute('content')||''):'';
const __mmFetch=window.fetch.bind(window);
window.fetch=function(input,init){
  init=init?Object.assign({},init):{};
  const src=(input&&typeof input==='object')?input:null;
  const m=String(init.method||(src&&src.method)||'GET').toUpperCase();
  if(CSRF&&m!=='GET'&&m!=='HEAD'&&m!=='OPTIONS'){
    const h=new Headers(init.headers||(src&&src.headers)||{});
    if(!h.has('X-CSRF-Token'))h.set('X-CSRF-Token',CSRF);
    init.headers=h;
  }
  return __mmFetch(input,init);
};
(function(){try{const t=localStorage.getItem('inbox-theme');if(t)document.documentElement.dataset.theme=t}catch(e){}})();
const el=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
// Server-side sanitised HTML only. ``html_safe`` is produced by inbox.htmlsanitize;
// raw ``html_body`` is never injected unless the backend marks it sanitised.
function safeMsgHtml(mm){if(!mm)return '';if(typeof mm.html_safe==='string'&&mm.html_safe.trim())return mm.html_safe;if(mm.html_sanitized===true&&typeof mm.html_body==='string'&&mm.html_body.trim())return mm.html_body;return ''}
function initials(s){const n=String(s||'?').split('@')[0].replace(/[^a-z0-9]+/gi,' ').trim().split(/\s+/);return ((n[0]||'?')[0]+(n[1]?n[1][0]:'')).toUpperCase()}
function avTone(s){let h=0;const t=String(s||'');for(let i=0;i<t.length;i++)h=(h*33+t.charCodeAt(i))>>>0;return 'av-'+(h%3)}
function av(s,size){const z=size||36;return `<div class="avatar ${avTone(s)}" style="width:${z}px;height:${z}px;flex-basis:${z}px;font-size:${Math.round(z*0.32)}px">${esc(initials(s))}</div>`}
function badge(t){const cls=t==='VERIFIED_MACHINE'?'b-ok':t==='CLASS_ONLY'?'b-warn':t==='QUARANTINED'?'b-bad':'b-mut';return `<span class="badge ${cls}">${esc(t.replace(/_/g,' '))}</span>`}
function stateBadge(s){const cls=s==='completed'?'b-quiet':s==='failed'?'b-bad':s==='input-required'?'b-warn':'b-mut';return `<span class="badge ${cls}">${esc(s.replace(/-/g,' '))}</span>`}
const VBADGE={verified:{w:'Verified',i:'✓',c:'b-ok'},failed:{w:'Failed',i:'✕',c:'b-bad'},unverified:{w:'Unverified',i:'?',c:'b-mut'},stale:{w:'Stale',i:'◷',c:'b-warn'}};
function vBadge(state,detail){const b=VBADGE[state]||VBADGE.unverified;return `<span class="badge ${b.c}" role="status" aria-label="${esc(b.w+': '+(detail||b.w))}" title="${esc(detail||b.w)}"><span class="ico" aria-hidden="true">${b.i}</span>${esc(b.w)}</span>`}
function quarantineHtml(p){if(!p)return '';return `<div class="msg" style="margin-top:10px">${esc(p.reason_text)}</div>
 <div class="splitview" role="group" aria-label="Key change split view">
  <div class="keybox old"><h4>Old key (pinned)</h4><div class="who">${esc(p.old.label||p.address||'unknown')}</div><div class="fp">${esc(p.old.short||'(none)')}</div>${p.old.key?`<div class="fp" style="margin-top:4px">${esc(p.old.key.slice(0,64))}</div>`:''}</div>
  <div class="keybox new"><h4>New key (presented)</h4><div class="who">${esc(p.new.label||p.address||'unknown')}</div><div class="fp">${esc(p.new.short||'(none)')}</div>${p.new.key?`<div class="fp" style="margin-top:4px">${esc(p.new.key.slice(0,64))}</div>`:''}</div>
 </div>
 <div class="vactions"><button type="button" id="b-keep">Keep old key</button><button type="button" class="primary" id="b-accept">Accept new key</button></div>`}
function toast(m){const t=el('toast');t.textContent=m;t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',2400)}
function fmtTime(ts){if(!ts)return '';const d=new Date(ts*1000);const now=new Date();return d.toDateString()===now.toDateString()?d.toLocaleTimeString([], {hour:'numeric',minute:'2-digit'}):d.toLocaleDateString([], {month:'short',day:'numeric'})}
function ic(p,s){return `<svg width="${s}" height="${s}" viewBox="0 0 256 256" fill="currentColor" aria-hidden="true" focusable="false"><path d="${p}"/></svg>`}
const I={star:ic('M239.18,97.26A16.38,16.38,0,0,0,224.92,86l-59-4.76L143.14,26.15a16.36,16.36,0,0,0-30.27,0L90.11,81.23,31.08,86a16.46,16.46,0,0,0-9.37,28.86l45,38.83L53,211.75a16.38,16.38,0,0,0,24.5,17.82L128,198.49l50.53,31.08A16.4,16.4,0,0,0,203,211.75l-13.76-58.07,45-38.83A16.43,16.43,0,0,0,239.18,97.26Zm-15.34,5.47-48.7,42a8,8,0,0,0-2.56,7.91l14.88,62.8a.37.37,0,0,1-.17.48c-.18.14-.23.11-.38,0l-54.72-33.65a8,8,0,0,0-8.38,0L69.09,215.94c-.15.09-.19.12-.38,0a.37.37,0,0,1-.17-.48l14.88-62.8a8,8,0,0,0-2.56-7.91l-48.7-42c-.12-.1-.23-.19-.13-.5s.18-.27.33-.29l63.92-5.16A8,8,0,0,0,103,91.86l24.62-59.61c.08-.17.11-.25.35-.25s.27.08.35.25L153,91.86a8,8,0,0,0,6.75,4.92l63.92,5.16c.15,0,.24,0,.33.29S224,102.63,223.84,102.73Z',15),starf:ic('M234.29,114.85l-45,38.83L203,211.75a16.4,16.4,0,0,1-24.5,17.82L128,198.49,77.47,229.57A16.4,16.4,0,0,1,53,211.75l13.76-58.07-45-38.83A16.46,16.46,0,0,1,31.08,86l59-4.76,22.76-55.08a16.36,16.36,0,0,1,30.27,0l22.75,55.08,59,4.76a16.46,16.46,0,0,1,9.37,28.86Z',15),back:ic('M224,128a8,8,0,0,1-8,8H59.31l58.35,58.34a8,8,0,0,1-11.32,11.32l-72-72a8,8,0,0,1,0-11.32l72-72a8,8,0,0,1,11.32,11.32L59.31,120H216A8,8,0,0,1,224,128Z',16),reply:ic('M232,144a64.07,64.07,0,0,1-64,64H80a8,8,0,0,1,0-16h88a48,48,0,0,0,0-96H51.31l34.35,34.34a8,8,0,0,1-11.32,11.32l-48-48a8,8,0,0,1,0-11.32l48-48A8,8,0,0,1,85.66,45.66L51.31,80H168A64.07,64.07,0,0,1,232,144Z',15),archive:ic('M224,48H32A16,16,0,0,0,16,64V88a16,16,0,0,0,16,16v88a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V104a16,16,0,0,0,16-16V64A16,16,0,0,0,224,48ZM208,192H48V104H208ZM224,88H32V64H224V88ZM96,136a8,8,0,0,1,8-8h48a8,8,0,0,1,0,16H104A8,8,0,0,1,96,136Z',15),trash:ic('M216,48H176V40a24,24,0,0,0-24-24H104A24,24,0,0,0,80,40v8H40a8,8,0,0,0,0,16h8V208a16,16,0,0,0,16,16H192a16,16,0,0,0,16-16V64h8a8,8,0,0,0,0-16ZM96,40a8,8,0,0,1,8-8h48a8,8,0,0,1,8,8v8H96Zm96,168H64V64H192ZM112,104v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Zm48,0v64a8,8,0,0,1-16,0V104a8,8,0,0,1,16,0Z',15),caret:ic('M213.66,101.66l-80,80a8,8,0,0,1-11.32,0l-80-80A8,8,0,0,1,53.66,90.34L128,164.69l74.34-74.35a8,8,0,0,1,11.32,11.32Z',14),tag:ic('M243.31,136,144,36.69A15.86,15.86,0,0,0,132.69,32H40a8,8,0,0,0-8,8v92.69A15.86,15.86,0,0,0,36.69,144L136,243.31a16,16,0,0,0,22.63,0l84.68-84.68a16,16,0,0,0,0-22.63Zm-96,96L48,132.69V48h84.69L232,147.31ZM96,84A12,12,0,1,1,84,72,12,12,0,0,1,96,84Z',14),paperclip:ic('M209.66,122.34a8,8,0,0,1,0,11.32l-82.05,82a56,56,0,0,1-79.2-79.21L147.67,35.73a40,40,0,1,1,56.61,56.55L105,193A24,24,0,1,1,71,159L154.3,74.38A8,8,0,1,1,165.7,85.6L82.39,170.31a8,8,0,1,0,11.27,11.36L192.93,81A24,24,0,1,0,159,47L59.76,147.68a40,40,0,1,0,56.53,56.62l82.06-82A8,8,0,0,1,209.66,122.34Z',13),lock:ic('M208,80H176V56a48,48,0,0,0-96,0V80H48A16,16,0,0,0,32,96V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V96A16,16,0,0,0,208,80ZM96,56a32,32,0,0,1,64,0V80H96ZM208,208H48V96H208V208Z',14),bolt:ic('M215.79,118.17a8,8,0,0,0-5-5.66L153.18,90.9l14.66-73.33a8,8,0,0,0-13.69-7l-112,120a8,8,0,0,0,3,13l57.63,21.61L88.16,238.43a8,8,0,0,0,13.69,7l112-120A8,8,0,0,0,215.79,118.17ZM109.37,214l10.47-52.38a8,8,0,0,0-5-9.06L62,132.71l84.62-90.66L136.16,94.43a8,8,0,0,0,5,9.06l52.8,19.8Z',13),check:ic('M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z',14),shieldCheck:ic('M208,40H48A16,16,0,0,0,32,56v56c0,52.72,25.52,84.67,46.93,102.19,23.06,18.86,46,25.26,47,25.53a8,8,0,0,0,4.2,0c1-.27,23.91-6.67,47-25.53C198.48,196.67,224,164.72,224,112V56A16,16,0,0,0,208,40Zm0,72c0,37.07-13.66,67.16-40.6,89.42A129.3,129.3,0,0,1,128,223.62a128.25,128.25,0,0,1-38.92-21.81C61.82,179.51,48,149.3,48,112l0-56,160,0ZM82.34,141.66a8,8,0,0,1,11.32-11.32L112,148.69l50.34-50.35a8,8,0,0,1,11.32,11.32l-56,56a8,8,0,0,1-11.32,0Z',13),inbox:ic('M208,32H48A16,16,0,0,0,32,48V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V48A16,16,0,0,0,208,32Zm0,16V152h-28.7A15.86,15.86,0,0,0,168,156.69L148.69,176H107.31L88,156.69A15.86,15.86,0,0,0,76.69,152H48V48Zm0,160H48V168H76.69L96,187.31A15.86,15.86,0,0,0,107.31,192h41.38A15.86,15.86,0,0,0,160,187.31L179.31,168H208v40Z',18)};
function fmtSize(n){const b=Number(n)||0;if(b<1024)return b+' B';if(b<1024*1024)return (b/1024).toFixed(b<10*1024?1:0)+' KB';return (b/(1024*1024)).toFixed(1)+' MB'}
function deliveryPill(d){
  if(!d||!d.status)return '';
  const st=String(d.status).toLowerCase();
  const cls=st==='sent'?'b-ok':st==='queued'?'b-warn':'b-bad';
  const word=st==='sent'?'Sent':st==='queued'?'Queued':st==='failed'?'Failed':st;
  const relay=d.relay?('relay '+d.relay):'';
  const when=d.at?new Date(d.at*1000).toLocaleString():'';
  const why=st==='failed'?(d.error||d.response||'No relay accepted the message'):(d.response||'');
  const bits=[why,relay,when];
  const title='Delivery '+word.toLowerCase()+(bits.filter(Boolean).length?' · '+bits.filter(Boolean).join(' · '):'');
  const dkim=(st==='sent'&&d.dkim)?`<span class="dkim">${ic('M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z',9)}DKIM</span>`:'';
  return `<span class="badge ${cls} dpill" role="status" aria-label="${esc(title)}" title="${esc(title)}">${esc(word)}${dkim}</span>`
}
function hlSnippet(s){return esc(s).replace(/&lt;mark&gt;/g,'<mark>').replace(/&lt;\/mark&gt;/g,'</mark>')}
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
function visibleThreads(){
  const ts=(QUERY&&SEARCH&&SEARCH.q===QUERY&&Array.isArray(SEARCH.threads)?SEARCH.threads:STATE.threads).filter(inFolder);
  if(!QUERY)return ts;
  // Server search already matched the query (FTS + operators); only the legacy
  // client-side substring filter runs when /api/search is unavailable.
  if(SEARCH&&SEARCH.q===QUERY)return ts;
  const q=QUERY.toLowerCase();
  return ts.filter(t=>(t.subject+' '+t.from+' '+t.intent+' '+t.snippet).toLowerCase().includes(q))
}
const FOLDERS={inbox:'Inbox',priority:'Priority',needs_review:'Needs review',quarantined:'Quarantined',starred:'Starred',sent:'Sent',archive:'Archive',trash:'Trash'};
const PRIMARY_TABS=['inbox','priority','needs_review','quarantined'];
const setN=(id,n)=>{el(id).textContent=n?n:''};
async function load(){const r=await fetch('/api/state');STATE=await r.json();renderChrome();renderList();if(QUERY)scheduleSearch(QUERY,0);if(SEL)openThread(SEL);else if(!isNarrow()){const ts=visibleThreads();if(ts.length)openThread(ts[0].id);else el('pane').innerHTML='<div class="pane-inner"><div class="empty"><div class="empty-ic">'+I.inbox+'</div><div class="empty-t">Nothing here</div><div class="empty-s">This view has no conversations yet.</div></div></div>'}}
function renderChrome(){const s=STATE.stats;const ts=STATE.threads;
 el('c-verified').textContent=s.verified;el('c-quar').textContent=s.quarantined;el('c-slash').textContent=s.sats_slashed;
 setN('n-inbox',ts.filter(t=>!t.deleted&&t.folder!=='sent'&&!t.archived&&!t.priority).length);
 setN('n-priority',ts.filter(t=>!t.deleted&&t.priority).length);
 setN('n-archive',ts.filter(t=>!t.deleted&&t.archived).length);
 setN('n-starred',ts.filter(t=>t.starred&&!t.deleted).length);
 setN('n-review',ts.filter(t=>!t.deleted&&t.task_state==='input-required').length);
 setN('n-quar',ts.filter(t=>!t.deleted&&(t.quarantined||t.trust==='QUARANTINED')).length);
 setN('n-sent',ts.filter(t=>t.folder==='sent'&&!t.deleted).length);
 setN('n-trash',ts.filter(t=>t.deleted).length);
 el('list-title').textContent=FOLDERS[FOLDER]||'Inbox';
 el('avatars').innerHTML=(STATE.avatars||[]).map(a=>`<div class="avrow" title="${esc(a.instructions)}"><span class="avmini ${avTone(a.name)}">${esc(initials(a.name))}</span><span class="avtxt"><b>${esc(a.name)}</b><i>${esc(a.role)}</i></span>${a.threads_assigned?`<span class="n">${a.threads_assigned}</span>`:''}</div>`).join('');
 const pp=STATE.price_policy||{};if(document.activeElement!==el('pol-price'))el('pol-price').value=pp.base_price_sats??100;el('pol-auction').checked=!!pp.auction;if(document.activeElement!==el('pol-slots'))el('pol-slots').value=pp.slots??3;
 const tabs=[['inbox','Inbox'],['priority','Priority'],['needs_review','Needs review'],['quarantined','Quarantined'],['starred','Starred'],['sent','Sent'],['archive','Archive'],['trash','Trash']].filter(([f])=>PRIMARY_TABS.includes(f)||f===FOLDER);
 el('tabs').innerHTML=tabs.map(([f,l])=>`<button type="button" class="tab ${FOLDER===f?'sel':''}" data-f="${f}">${l}</button>`).join('');
 document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{FOLDER=t.dataset.f;syncNav();renderChrome();renderList()});
}
function syncNav(){document.querySelectorAll('.nav').forEach(n=>n.classList.toggle('sel',n.dataset.f===FOLDER))}
function setSearchHint(){
  const h=el('search-hint');if(!h)return;
  const active=!!(QUERY&&SEARCH&&SEARCH.q===QUERY&&SEARCH.hint);
  h.hidden=!active;
  if(active)h.textContent=SEARCH.hint;
}
function scheduleSearch(q,delay){
  clearTimeout(SEARCH_TIMER);
  if(!q){SEARCH=null;SEARCHTOKEN++;if(SEARCH_ABORT){SEARCH_ABORT.abort();SEARCH_ABORT=null}setSearchHint();return}
  SEARCH_TIMER=setTimeout(()=>runSearch(q),delay==null?150:delay);
}
async function runSearch(q){
  const token=++SEARCHTOKEN;
  if(SEARCH_ABORT)SEARCH_ABORT.abort();
  const ctl=new AbortController();SEARCH_ABORT=ctl;
  try{
    const r=await fetch('/api/search?q='+encodeURIComponent(q)+'&limit=50',{signal:ctl.signal});
    if(!r.ok)throw new Error('search '+r.status);
    const j=await r.json();
    if(token!==SEARCHTOKEN||QUERY!==q)return;
    const rank={},snips={};(j.results||[]).forEach(x=>{rank[x.id]=x.score||0;snips[x.id]=x.snippet||''});
    // ``threads`` carries the full summaries (folders, trust, delivery); the
    // FTS ``results`` order re-ranks them best match first.
    const threads=(Array.isArray(j.threads)?j.threads:[])
      .map((t,i)=>({t,i}))
      .sort((a,b)=>((rank[b.t.id]??-1)-(rank[a.t.id]??-1))||a.i-b.i)
      .map(x=>x.t);
    SEARCH={q,threads,snips,hint:Object.keys(rank).length>0?'Ranked':(threads.length?'Matches':'')};
  }catch(e){
    if(e&&e.name==='AbortError')return;
    if(token!==SEARCHTOKEN)return;
    SEARCH=null; // fall back to the existing client-side substring filter
  }
  if(SEARCH_ABORT===ctl)SEARCH_ABORT=null;
  renderList();
}
function renderList(){const ts=visibleThreads();el('list-count').textContent=ts.length?String(ts.length):'';setSearchHint();el('list').innerHTML=ts.length?ts.map(t=>`
 <div class="row ${t.id===SEL?'sel':''} ${t.task_state==='input-required'?'unread':''}" data-id="${esc(t.id)}">
  <input type="checkbox" class="chk" data-chk="${esc(t.id)}" ${SELECTED.has(t.id)?'checked':''} title="Select" aria-label="Select conversation"/>
  ${av(t.from,36)}
  <div class="rowmain">
   <div class="rowline1"><span class="sender" title="${esc(t.from)}">${esc(t.from.split('@')[0])}</span><span class="rt"><span class="time">${fmtTime(t.created_at)}</span><button type="button" class="star ${t.starred?'on':''}" data-star="${esc(t.id)}" title="Star" aria-label="${t.starred?'Unstar':'Star'}">${t.starred?I.starf:I.star}</button></span></div>
   <div class="subj">${esc(t.subject)}</div>
   <div class="snip">${(QUERY&&SEARCH&&SEARCH.q===QUERY&&SEARCH.snips&&SEARCH.snips[t.id])?hlSnippet(SEARCH.snips[t.id]):esc(t.snippet||t.intent||'')}</div>
   <div class="rowflags">${badge(t.trust)}${stateBadge(t.task_state)}${(t.labels||[]).map(l=>`<span class="flag">${esc(l)}</span>`).join('')}${t.assignee?`<span class="flag">@${esc(t.assignee)}</span>`:''}</div>
  </div>
 </div>`).join(''):`<div class="empty"><div class="empty-ic">${I.inbox}</div><div class="empty-t">No conversations</div><div class="empty-s">Nothing in this view yet.</div></div>`;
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
function swarmHtml(sw){if(!sw||!sw.legs)return '<div class="msg" style="margin-top:0">No swarm run yet.</div>';return `<div class="msg" style="margin-top:0">status <b style="color:var(--text)">${esc(sw.status)}</b> · policy says <b style="color:var(--text)">${esc(sw.policy_action)}</b></div>`+sw.legs.map(l=>`<div class="swleg"><b>${esc(l.avatar_name)}</b> → <b>${esc(l.action)}</b> · score ${esc(l.score)} ${l.promoted?'<span class="badge b-ok">promoted</span>':''}<br>${esc(l.rationale)}</div>`).join('')}
async function openThread(id){SEL=id;if(isNarrow())el('sidebar').classList.add('collapsed');document.getElementById('layout').classList.add('thread-open');const r=await fetch('/api/thread/'+encodeURIComponent(id));const t=await r.json();if(SEL!==id)return;if(!t||t.error){el('pane').innerHTML='<div class="pane-inner"><div class="empty"><div class="empty-t">Conversation not found</div><div class="empty-s">It may have been moved or deleted.</div></div></div>';return}
 renderList();const m=t.messages[t.messages.length-1];const tri=t.triage;const q=tri.quarantined;
  const cmd=((m.typed_intent||{}).command)||'';
  const isPlain=!cmd||/^mail\.(compose|reply|forward)\.v1$/.test(cmd);
  const TRI_WORD={PROGRAMMATIC_DETERMINISTIC:'routine',AGENTIC_LOCAL_LLM:'needs judgement',QUARANTINED:'quarantined'};
 const cur=STATE.threads.find(x=>x.id===id)||{};
 const v=t.verification||{};
 const showVcard=!!(v.pending||(v.badge&&/unverified|failed|stale/i.test(v.badge.state||'')&&t.trust!=='VERIFIED_MACHINE'));
 const delivery=deliveryPill(t.delivery||cur.delivery);
 const vcard=showVcard?`<section class="card vcard"><h3>Sender verification</h3><div class="vmsg">${vBadge(v.badge.state,v.badge.detail)}<span>${esc(v.badge.detail||v.badge.description||'')}</span></div>${quarantineHtml(v.pending)}</section>`:'';
 const msgs=t.messages.map((mm,idx)=>{const last=idx===t.messages.length-1;const atts=(mm.attachments||[]).length?`<div class="atts">${mm.attachments.map(a=>`<a class="att" href="/api/attach/${esc(encodeURIComponent(a.hash))}" download="${esc(a.filename)}" title="Download ${esc(a.filename)} · ${esc(fmtSize(a.size))}" aria-label="Download ${esc(a.filename)} (${esc(fmtSize(a.size))})">${I.paperclip}<span class="attname">${esc(a.filename)}</span><span>${esc(fmtSize(a.size))}</span></a>`).join('')}</div>`:'';const sep=(idx===0&&!last)?'<div class="msgsep" role="separator" aria-label="Earlier messages"><span>Earlier message</span></div>':'';const mhead=last?'':`<div class="mhead">${av(mm.from,26)}<span class="mfrom">${esc(mm.from)}</span>${badge(mm.trust)}<span class="mtime">${fmtTime(mm.created_at)}</span></div>`;const html=safeMsgHtml(mm);const prose=html?`<div class="prose htmlbody ${last&&q?'q':''}">${html}</div>`:`<div class="prose ${last&&q?'q':''}">${esc(mm.fenced_markdown||mm.human_markdown||'')}</div>`;return `${sep}<article class="card msgcard">${mhead}
  ${prose}
  ${last&&q?`<div class="qnote">${I.lock}<span>Quarantined · this text can never trigger an action.</span></div>`:''}
  ${atts}</article>`}).join('');
 const pp=STATE.price_policy||{};
 const assignee=cur.assignee?('@'+((((STATE.avatars||[]).find(a=>a.id===cur.assignee)||{}).name)||cur.assignee)):'Unassigned';
 const actionCard=!isPlain?`<section class="card actioncard"><div class="cardhead"><h3>Requested action</h3><span class="cmdchip">${esc(cmd)}</span></div>
  <pre>${esc(JSON.stringify(m.typed_intent,null,2))}</pre>
  <div class="cap"><span class="capitem"><span class="caplab">Capability</span> <span class="mono">${esc(m.capability||'none')}</span></span><span class="capitem"><span class="caplab">Postage</span> ${m.postage?`<span class="mono">${esc(m.postage.bond_id)} · ${esc(m.postage.amount_sats)} sats · ${esc(m.postage.state)}</span>`:'<span class="mono">none</span>'}</span></div>
  <div class="actions">
   <button type="button" class="primary" id="b-approve" ${q?'disabled':''}>${I.check}Approve intent</button>
   <button type="button" id="b-reject">Reject · refund</button>
   <button type="button" class="danger" id="b-slash" ${m.postage?'':'disabled'}>Slash bond</button>
  </div></section>`:'';
 const triLine=(!isPlain||q)?`<div class="triline" title="${esc(tri.rationale||'')}"><span class="tlab">${I.bolt}Triage</span><span class="tsep">·</span><b>${esc(TRI_WORD[tri.classification]||tri.classification)}</b><span class="tsep">·</span><span>${esc(tri.suggested_action)}</span>${(tri.flags||[]).filter(f=>f!=='OK').map(f=>`<span class="flag">${esc(f)}</span>`).join('')}</div>`:'';
 el('pane').innerHTML=`<div class="pane-inner">
 <div class="ptool">
  <button type="button" class="iconbtn" id="b-back" title="Back" aria-label="Back">${I.back}</button>
  <button type="button" class="iconbtn" id="b-reply" title="Reply" aria-label="Reply">${I.reply}<span class="blab">Reply</span></button>
  <button type="button" class="iconbtn ${cur.starred?'on':''}" id="b-star" title="${cur.starred?'Starred':'Star'}" aria-label="${cur.starred?'Starred':'Star'}">${cur.starred?I.starf:I.star}<span class="blab">${cur.starred?'Starred':'Star'}</span></button>
  <button type="button" class="iconbtn" id="b-archive" title="${cur.archived?'Unarchive':'Archive'}" aria-label="${cur.archived?'Unarchive':'Archive'}">${I.archive}<span class="blab">${cur.archived?'Unarchive':'Archive'}</span></button>
  <button type="button" class="iconbtn" id="b-trash" title="${cur.deleted?'Restore':'Trash'}" aria-label="${cur.deleted?'Restore':'Trash'}">${I.trash}<span class="blab">${cur.deleted?'Restore':'Trash'}</span></button>
  <span class="pright">${I.tag}<select id="label-sel" title="Label" aria-label="Label">${['','finance','ops','security','energy'].map(l=>`<option value="${l}" ${((cur.labels||[])[0]||'')===l?'selected':''}>${l?('Label: '+l):'No label'}</option>`).join('')}</select></span>
 </div>
 <h1 class="psubject">${esc(t.subject)}</h1>
 <div class="senderline"${(m.from_did||'').trim()?` title="${esc(m.from_did)}"`:''}>${av(m.from,40)}<div class="sinfo"><div class="who"><span class="addr">${esc(m.from)}</span>${badge(t.trust)}</div><div class="meta">${(t.to||m.to)?`To: ${esc(t.to||m.to)} <span class="tsep">·</span> `:''}trust ${esc(t.trust_score)}${isPlain?'':` <span class="tsep">·</span> `+stateBadge(t.task_state)}${delivery?` <span class="tsep">·</span> `+delivery:''}</div></div><span class="time">${fmtTime(m.created_at)}</span></div>
 ${vcard}
 ${msgs}
 ${actionCard}
 ${triLine}
 <details class="fold"><summary>${I.caret}<span class="fold-t">Priority &amp; routing</span><span class="fold-s">Paid inbox · reserve ${esc(pp.base_price_sats||0)} sats · ${pp.auction?'auction':'fixed price'} · ${assignee}</span></summary>
 <div class="card"><h3>Paid inbox · priority access</h3>
  <div class="msg" style="margin-top:0">Reserve <b style="color:var(--text)">${esc(pp.base_price_sats||0)} sats</b> · ${pp.auction?'auction · '+esc(pp.slots)+' slots':'fixed price'} · refund on reply ${pp.refund_on_reply?'on':'off'}</div>
  ${cur.priority?`<div class="msg" style="color:var(--text-2)">In priority inbox · ${esc(cur.bid_amount)} sats</div>`:`<div class="actions"><input id="bid-amt" type="number" min="1" value="${esc(pp.base_price_sats||100)}" aria-label="Bid amount in sats"/><button type="button" class="primary" id="b-bid">Pay to prioritise</button><button type="button" id="b-close-auction">Close auction</button></div>`}</div>
 <div class="card"><h3>Avatars &amp; swarm</h3>
  <div class="actions" style="margin-top:0"><select id="assign-sel" aria-label="Assign avatar">${avatarOptions(t.assignee)}</select>
   <button type="button" id="b-assign">Assign</button>
   <button type="button" id="b-swarm" class="primary">Run swarm triage</button></div>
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
document.querySelectorAll('.nav').forEach(n=>{n.onclick=()=>{FOLDER=n.dataset.f;syncNav();renderChrome();renderList();const ts=visibleThreads();if(ts.length)openThread(ts[0].id);if(isNarrow())el('sidebar').classList.add('collapsed')};n.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();n.click()}}});
const isNarrow=()=>window.matchMedia('(max-width: 980px)').matches;
if(isNarrow())el('sidebar').classList.add('collapsed');
el('burger').onclick=()=>el('sidebar').classList.toggle('collapsed');
el('q').addEventListener('input',e=>{QUERY=e.target.value.trim();renderList();scheduleSearch(QUERY)});
function openCompose(isReply){if(!isReply)REPLY_THREAD=null;PENDING_ATTS=[];renderAtts();el('compose-ov').classList.add('open');el('c-to').focus()}
function closeCompose(){el('compose-ov').classList.remove('open');REPLY_THREAD=null;PENDING_ATTS=[];renderAtts()}
function renderAtts(){el('c-atts').innerHTML=PENDING_ATTS.map(a=>`<span class="flag attflag">${I.paperclip}<span>${esc(a.filename)} · ${esc(a.size)} B</span></span>`).join('')}
el('compose-ov').addEventListener('mousedown',e=>{if(e.target===el('compose-ov'))closeCompose()});
el('c-files').onchange=async e=>{for(const f of Array.from(e.target.files||[])){const b64=await new Promise((res,rej)=>{const r=new FileReader();r.onload=()=>res(String(r.result).split(',')[1]||'');r.onerror=rej;r.readAsDataURL(f)});const r=await fetch('/api/attach',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:f.name,mime:f.type||'application/octet-stream',data_b64:b64})});const j=await r.json();if(r.ok){PENDING_ATTS.push(j);renderAtts()}else{toast('Attach · '+(j.error||'error'))}}e.target.value=''};
el('btn-compose').onclick=()=>{el('c-to').value='';el('c-subj').value='';el('c-body').value='';openCompose(false)};el('c-close').onclick=closeCompose;el('c-cancel').onclick=closeCompose;
el('c-send').onclick=async()=>{const btn=el('c-send');if(btn.disabled)return;btn.disabled=true;try{const replyTo=REPLY_THREAD;const atts=PENDING_ATTS.map(a=>a.hash);const r=await fetch('/api/compose',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({from:'laptop@dirgha.mail',to:el('c-to').value,subject:el('c-subj').value,body:el('c-body').value,reply_to_thread:replyTo,attachments:atts})});const j=await r.json();if(!r.ok){toast('Compose · '+(j.error||'error'));return}el('c-to').value='';el('c-subj').value='';el('c-body').value='';closeCompose();if(replyTo){await load();toast('Reply sent');return}const t=j.thread||{};const tid=t.id;FOLDER=t.folder||'sent';syncNav();await load();undoToast(FOLDER==='inbox'?'Delivered to Inbox':'Message sent',tid)}catch(e){toast('Compose · network error')}finally{btn.disabled=false}};
function undoToast(msg,tid){const t=el('toast');t.innerHTML=esc(msg)+' <button id="undo-btn">Undo</button>';t.style.display='block';clearTimeout(window.__tt);window.__tt=setTimeout(()=>t.style.display='none',6000);el('undo-btn').onclick=async()=>{t.style.display='none';await fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:tid,deleted:true})});FOLDER='inbox';syncNav();await load();toast('Send undone')}}
el('themebtn').onclick=()=>{const cur=document.documentElement.dataset.theme==='light'?'':'light';document.documentElement.dataset.theme=cur;try{localStorage.setItem('inbox-theme',cur)}catch(e){}};
(function(){const b=el('signoutbtn');if(!b||!CSRF)return;b.style.display='inline-flex';b.onclick=async()=>{try{await fetch('/logout',{method:'POST'})}catch(e){}location.href='/'};})();
el('pol-save').onclick=async()=>{const r=await fetch('/api/price',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({recipient:'laptop@dirgha.mail',base_price_sats:parseInt(el('pol-price').value||'0',10),auction:el('pol-auction').checked,slots:parseInt(el('pol-slots').value||'1',10)})});const j=await r.json();toast(r.ok?'Policy saved':'Policy error');await load()};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&el('compose-ov').classList.contains('open'))closeCompose()});
document.addEventListener('keydown',e=>{if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'){e.preventDefault();el('q').focus();el('q').select();return}if(e.target&&(e.target.tagName==='INPUT'||e.target.tagName==='TEXTAREA'||e.target.tagName==='SELECT'))return;if(e.key==='/'){e.preventDefault();el('q').focus()}else if(e.key==='c'){openCompose()}else if(e.key==='j')move(1);else if(e.key==='k')move(-1);else if(e.key==='a'&&SEL){const b=el('b-approve');if(b&&!b.disabled)act(SEL,'approve')}else if(e.key==='r'&&SEL){const b=el('b-reject');if(b)act(SEL,'reject')}else if(e.key==='s'&&SEL){const b=el('b-slash');if(b&&!b.disabled)act(SEL,'slash')}else if(e.key==='e'&&SEL){fetch('/api/trash',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({thread_id:SEL,deleted:true})}).then(()=>{SEL=null;load()})}});
fetch('/api/taxonomy').then(r=>r.json()).then(tx=>{el('legend').innerHTML='<span><b style="color:var(--text-2)">Trust</b> '+Object.keys(tx.trust_levels).map(k=>`<span class="flag" title="${esc(tx.trust_levels[k])}">${esc(k)}</span>`).join(' ')+'</span><span><b style="color:var(--text-2)">States</b> '+Object.keys(tx.task_states).map(k=>`<span class="flag" title="${esc(tx.task_states[k])}">${esc(k)}</span>`).join(' ')+'</span>'}).catch(()=>{});
let __live=null;
if(!location.search.includes('noevents')){try{const es=new EventSource('/api/events');es.onmessage=()=>{clearTimeout(__live);__live=setTimeout(()=>{if(!el('compose-ov').classList.contains('open'))load()},150)};}catch(e){}}
load().then(()=>{try{const p=new URLSearchParams(location.search);const f=p.get('folder');const th=p.get('thread');if(f){FOLDER=f;syncNav();renderChrome();renderList();const ts=visibleThreads();if(!th&&ts.length&&!isNarrow())openThread(ts[0].id)}if(th)openThread(th)}catch(e){}});
if('serviceWorker' in navigator && location.protocol!=='file:'){navigator.serviceWorker.register('/sw.js',{scope:'/'}).catch(()=>{})}
</script>
</body>
</html>
"""

LOGIN_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Machine Mail — Sign in</title>
<style>
:root{--bg:#0b0b0d;--surface:#141416;--surface-2:#19191c;--border:rgba(255,255,255,.09);--border-strong:rgba(255,255,255,.16);--text:#f5f5f7;--text-2:#c4c4cc;--text-3:#9c9ca6;--primary-bg:#f5f5f7;--primary-fg:#0b0b0d;--primary-hover:#ffffff;--ring:0 0 0 3px rgba(255,255,255,.10);--font:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI Variable","Segoe UI",Inter,system-ui,sans-serif;color-scheme:dark}
@media (prefers-color-scheme: light){:root{--bg:#f7f7f8;--surface:#ffffff;--surface-2:#f4f4f6;--border:rgba(0,0,0,.09);--border-strong:rgba(0,0,0,.17);--text:#1d1d1f;--text-2:#424248;--text-3:#66666e;--primary-bg:#1d1d1f;--primary-fg:#f7f7f8;--primary-hover:#2f2f34;--ring:0 0 0 3px rgba(0,0,0,.10);color-scheme:light}}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);display:flex;align-items:center;justify-content:center;padding:24px;-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:360px;background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:28px;box-shadow:0 28px 70px rgba(0,0,0,.35)}
.brand{display:flex;align-items:center;gap:9px;font-weight:650;letter-spacing:-.01em;margin-bottom:6px}
.mark{width:24px;height:24px;border-radius:7px;background:linear-gradient(180deg,#2c2c33,#18181c);border:1px solid var(--border-strong);display:inline-flex;align-items:center;justify-content:center;color:#e4e4ea;font-size:12px}
h1{font-size:17px;line-height:1.3;margin:14px 0 4px;font-weight:650;letter-spacing:-.01em}
.sub{margin:0 0 20px;color:var(--text-3);font-size:13px}
label{display:block;font-size:12px;font-weight:600;color:var(--text-2);margin-bottom:6px}
input[type="password"]{width:100%;height:38px;padding:0 12px;border-radius:10px;border:1px solid var(--border-strong);background:var(--surface-2);color:var(--text);font:inherit;font-size:14px;outline:none}
input[type="password"]:focus{box-shadow:var(--ring);border-color:var(--border-strong)}
button{width:100%;height:38px;margin-top:14px;border:0;border-radius:10px;background:var(--primary-bg);color:var(--primary-fg);font:inherit;font-size:13.5px;font-weight:650;cursor:pointer}
button:hover{background:var(--primary-hover)}
button:focus-visible{outline:none;box-shadow:var(--ring)}
.err{min-height:0;margin:12px 0 0;color:var(--text-2);font-size:12.5px;line-height:1.4}
.err:empty{display:none}
@media (prefers-color-scheme: light){.mark{background:linear-gradient(180deg,#ffffff,#e6e6eb);color:#34343a}}
</style>
</head>
<body>
<main class="card">
  <div class="brand"><span class="mark" aria-hidden="true">M</span><span>Machine Mail</span></div>
  <h1>Sign in</h1>
  <p class="sub">Enter the console password to continue.</p>
  <form method="post" action="/login" autocomplete="off">
    <input type="hidden" name="csrf" value="{{csrf}}"/>
    <label for="password">Console password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" autofocus required/>
    <button type="submit">Sign in</button>
    <p class="err" role="alert">{{error}}</p>
  </form>
</main>
</body>
</html>
"""
