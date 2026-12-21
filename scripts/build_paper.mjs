/**
 * Build and validate the Machine Mail v0.1.1 preprint review copy with zero dependencies.
 *
 *   1. Regenerates paper/paper.html from paper/paper.md: a Dirgha-style technical
 *      one-pager (hero, KPI strip, inline SVG architecture/measurement figures,
 *      sticky TOC rail, full safely-escaped manuscript).
 *   2. Runs static checks on paper/paper.md:
 *        - no YAML front matter, required Savvy-style header lines present
 *        - numbered references contiguous and every [n] citation resolves
 *        - Markdown table rows have consistent column counts
 *        - reports word counts (prose, table cells, references)
 *
 * Usage: node scripts/build_paper.mjs
 * Exit code 1 if any static check fails. Writes only paper/paper.html.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function safeHref(raw) {
  const trimmed = String(raw).trim();
  if (/^(https?:\/\/|mailto:|\/|#|\.\/|\.\.\/)/i.test(trimmed)) return escapeHtml(trimmed);
  return '#';
}

function renderInline(md) {
  const codeTokens = [];
  let s = String(md).replace(/`([^`]+)`/g, (_m, code) => {
    const idx = codeTokens.length;
    codeTokens.push(`<code>${escapeHtml(code)}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  s = escapeHtml(s);

  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_m, label, url) => {
    const href = safeHref(url.replaceAll('&amp;', '&'));
    const external = /^https?:\/\//i.test(url);
    const extra = external ? ' target="_blank" rel="noopener"' : '';
    return `<a href="${href}"${extra}>${label}</a>`;
  });

  s = s.replace(/(^|[\s(>])(https?:\/\/[^\s<)>"']+)/g, (_full, pre, url) => {
    const clean = url.replace(/[.,;:]+$/, '');
    const trail = url.slice(clean.length);
    return `${pre}<a href="${safeHref(clean.replaceAll('&amp;', '&'))}" target="_blank" rel="noopener">${clean}</a>${trail}`;
  });

  s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, '$1<em>$2</em>');

  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeTokens[Number(idx)]);
  return s;
}

function slugify(text) {
  return String(text)
    .toLowerCase()
    .replace(/`+/g, '')
    .replace(/[^a-z0-9\s-]/g, '')
    .trim()
    .replace(/\s+/g, '-')
    .slice(0, 80);
}

function isTableSeparator(line) {
  return /^\s*\|?[\s:-]+\|[\s|:-]*\|?\s*$/.test(line) && line.includes('-');
}

function splitTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.slice(0, -1);
  return trimmed.split('|').map((cell) => cell.trim());
}

function markdownToHtml(md) {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  const out = [];
  const toc = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    if (/^\s*$/.test(line)) {
      i++;
      continue;
    }

    const fence = line.match(/^```(\S*)\s*$/);
    if (fence) {
      const lang = fence[1] ? ` class="language-${escapeHtml(fence[1])}"` : '';
      const buf = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        buf.push(lines[i]);
        i++;
      }
      i++;
      out.push(`<pre><code${lang}>${escapeHtml(buf.join('\n'))}</code></pre>`);
      continue;
    }

    if (/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(line)) {
      out.push('<hr />');
      i++;
      continue;
    }

    const h = line.match(/^(#{1,4})\s+(.+?)\s*$/);
    if (h) {
      const level = h[1].length;
      const text = h[2];
      const id = slugify(text);
      if (level === 2) toc.push({ id, label: text.replace(/`/g, '') });
      out.push(`<h${level} id="${id}">${renderInline(text)}</h${level}>`);
      i++;
      continue;
    }

    if (/^\s*>\s?/.test(line)) {
      const buf = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      out.push(`<blockquote><p>${renderInline(buf.join(' '))}</p></blockquote>`);
      continue;
    }

    if (line.includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      const headers = splitTableRow(line);
      const sepCells = splitTableRow(lines[i + 1]);
      const aligns = sepCells.map((c) => {
        if (c.startsWith(':') && c.endsWith(':')) return 'center';
        if (c.endsWith(':')) return 'right';
        return 'left';
      });
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && !/^\s*$/.test(lines[i])) {
        rows.push(splitTableRow(lines[i]));
        i++;
      }
      const thead = `<thead><tr>${headers
        .map((c, idx) => `<th style="text-align:${aligns[idx] || 'left'}">${renderInline(c)}</th>`)
        .join('')}</tr></thead>`;
      const tbody = `<tbody>${rows
        .map(
          (r) =>
            `<tr>${headers
              .map((_, idx) => `<td style="text-align:${aligns[idx] || 'left'}">${renderInline(r[idx] ?? '')}</td>`)
              .join('')}</tr>`,
        )
        .join('')}</tbody>`;
      out.push(`<div class="table-wrap"><table>\n${thead}\n${tbody}\n</table></div>`);
      continue;
    }

    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && (/^\s*\d+\.\s+/.test(lines[i]) || (/^\s{2,}\S/.test(lines[i]) && items.length))) {
        if (/^\s*\d+\.\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*\d+\.\s+/, ''));
        } else {
          items[items.length - 1] += ` ${lines[i].trim()}`;
        }
        i++;
      }
      out.push(`<ol>\n${items.map((it) => `  <li>${renderInline(it)}</li>`).join('\n')}\n</ol>`);
      continue;
    }

    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && (/^\s*[-*]\s+/.test(lines[i]) || (/^\s{2,}\S/.test(lines[i]) && items.length))) {
        if (/^\s*[-*]\s+/.test(lines[i])) {
          items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
        } else {
          items[items.length - 1] += ` ${lines[i].trim()}`;
        }
        i++;
      }
      out.push(`<ul>\n${items.map((it) => `  <li>${renderInline(it)}</li>`).join('\n')}\n</ul>`);
      continue;
    }

    const p = [];
    while (
      i < lines.length &&
      !/^\s*$/.test(lines[i]) &&
      !/^(#{1,4})\s+/.test(lines[i]) &&
      !/^```/.test(lines[i]) &&
      !/^\s*>\s?/.test(lines[i]) &&
      !/^\s*(?:---+|___+|\*\*\*+)\s*$/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !(lines[i].includes('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1]))
    ) {
      p.push(lines[i].trim());
      i++;
    }
    if (p.length) out.push(`<p>${renderInline(p.join(' '))}</p>`);
  }

  return { body: out.join('\n'), toc };
}

/* ------------------------------------------------------------------ figures */

function buildArchitectureSvg() {
  const nodes = [
    { x: 16, num: '01', title: 'Device keys', sub: 'did:key + P-256', detail: 'secp256k1 / 0xe7', note: 'attestable, not attested', accent: '#3f444e' },
    { x: 198, num: '02', title: 'postboxd', sub: 'Loopback daemon', detail: 'SMTP · IMAP · JMAP · MCP', note: '127.0.0.1 by default', accent: '#3f444e' },
    { x: 380, num: '03', title: 'Envelopes', sub: 'NIP-44 v2 / NIP-59', detail: 'seal + gift wrap', note: 'live relay 2026-12-20', accent: '#22c55e' },
    { x: 562, num: '04', title: 'Rail or mesh', sub: 'Relays / LAN / radio', detail: 'wss · Blossom · models', note: '6 of 22 relays answered', accent: '#f59e0b' },
    { x: 744, num: '05', title: 'Dirgha Inbox', sub: 'Gate · triage · paid', detail: 'store-enforced 403', note: 'approve only VERIFIED', accent: '#22c55e' },
    { x: 926, num: '06', title: 'Clients', sub: 'K-9 · PWA · agents', detail: 'IMAP/SMTP TLS · 24 MCP', note: 'K-9 + agent verified', accent: '#22c55e' },
  ];
  const boxes = nodes
    .map((n, idx) => {
      const arrow =
        idx < nodes.length - 1
          ? `<line x1="${n.x + 158}" y1="76" x2="${n.x + 180}" y2="76" stroke="#525763" stroke-width="1.5" />
             <polygon points="${n.x + 178},72 ${n.x + 186},76 ${n.x + 178},80" fill="#8b92a1" />`
          : '';
      return `
        <g>
          <rect x="${n.x}" y="26" width="158" height="100" rx="8" fill="#1d212a" stroke="#313643" stroke-width="1" />
          <line x1="${n.x + 12}" y1="26" x2="${n.x + 52}" y2="26" stroke="${n.accent}" stroke-width="2" />
          <text x="${n.x + 14}" y="48" fill="#8b92a1" font-family="JetBrains Mono, monospace" font-size="10">${n.num}</text>
          <text x="${n.x + 14}" y="68" fill="#f4f4f5" font-family="Plus Jakarta Sans, sans-serif" font-size="13.5" font-weight="700">${n.title}</text>
          <text x="${n.x + 14}" y="86" fill="#c7cbd4" font-family="DM Sans, sans-serif" font-size="11.5">${n.sub}</text>
          <text x="${n.x + 14}" y="109" fill="#9ca3af" font-family="JetBrains Mono, monospace" font-size="9.5">${n.detail}</text>
          <text x="${n.x + 79}" y="150" text-anchor="middle" fill="#a1a7b3" font-family="JetBrains Mono, monospace" font-size="10">${n.note}</text>
        </g>
        ${arrow}`;
    })
    .join('\n');
  return `<svg class="chart-svg" viewBox="0 0 1100 172" role="img" aria-label="Six-stage Machine Mail architecture from device keys through postboxd and sealed envelopes to Dirgha Inbox and clients">
    <line x1="16" y1="136" x2="1084" y2="136" stroke="#242934" stroke-width="1" stroke-dasharray="3 4" />
    ${boxes}
  </svg>`;
}

function buildTimelineSvg() {
  const rows = [
    { label: 'Relay publish', meta: '2026-12-20', val: 9.72, y: 26, fill: '#111318' },
    { label: 'Relay pull #1', meta: 'imported 0', val: 7.35, y: 60, fill: '#a1a1aa' },
    { label: 'Relay pull #2', meta: 'imported 1', val: 4.45, y: 94, fill: '#166534' },
    { label: 'Publish to imported', meta: 'th-imp-001', val: 25.5, y: 128, fill: '#3f444e' },
    { label: 'k9-setup self-check', meta: 'TLS + LOGIN', val: 12.29, y: 162, fill: '#111318' },
    { label: 'MCP agent rehearsal', meta: '13 s, exit 0', val: 13.0, y: 196, fill: '#166534' },
  ];
  const x0 = 190;
  const maxVal = 28;
  const maxW = 310;
  const bars = rows
    .map((r) => {
      const w = (r.val / maxVal) * maxW;
      return `
        <text x="178" y="${r.y + 8}" text-anchor="end" fill="#111318" font-family="DM Sans, sans-serif" font-size="11.5" font-weight="600">${r.label}</text>
        <text x="178" y="${r.y + 21}" text-anchor="end" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="9">${r.meta}</text>
        <rect x="${x0}" y="${r.y}" width="${w.toFixed(1)}" height="20" rx="3" fill="${r.fill}" />
        <text x="${(x0 + w + 7).toFixed(1)}" y="${r.y + 14}" fill="#111318" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="600">${r.val.toFixed(2)} s</text>`;
    })
    .join('\n');
  const grid = [0, 5, 10, 15, 20, 25]
    .map((t) => {
      const x = x0 + (t / maxVal) * maxW;
      return `<line x1="${x}" y1="18" x2="${x}" y2="228" stroke="#e4e4e7" stroke-width="1" />
              <text x="${x}" y="244" text-anchor="middle" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="10">${t} s</text>`;
    })
    .join('\n');
  return `<svg class="chart-svg" viewBox="0 0 568 258" role="img" aria-label="Dated live observation timings: relay publish and pulls, k9-setup self-check, and MCP agent rehearsal">
    ${grid}
    ${bars}
  </svg>`;
}

function buildRelaySvg() {
  const answered = [
    'relay.primal.net',
    'relay.ditto.pub',
    'relay.nostrcheck.me',
    'relay.snort.social',
    'relay.nostr.place',
    'relay.nostr.info',
  ];
  const total = 22;
  const cellW = 46;
  const cells = [];
  for (let i = 0; i < total; i++) {
    const col = i % 11;
    const row = Math.floor(i / 11);
    const x = 24 + col * cellW;
    const y = 44 + row * 52;
    const ok = i < 6;
    cells.push(
      `<rect x="${x}" y="${y}" width="38" height="38" rx="4" fill="${ok ? '#166534' : '#e4e4e7'}" />
       <text x="${x + 19}" y="${y + 24}" text-anchor="middle" fill="${ok ? '#ffffff' : '#8b92a1'}" font-family="JetBrains Mono, monospace" font-size="11" font-weight="600">${ok ? '✓' : '–'}</text>`,
    );
  }
  const list = answered
    .map(
      (r, idx) =>
        `<text x="24" y="${168 + idx * 15}" fill="#3f444e" font-family="JetBrains Mono, monospace" font-size="10">${r}</text>`,
    )
    .join('\n');
  return `<svg class="chart-svg" viewBox="0 0 568 270" role="img" aria-label="Public Nostr relay reachability on 2026-12-19: 6 of 22 relays answered">
    <text x="24" y="26" fill="#111318" font-family="DM Sans, sans-serif" font-size="12" font-weight="600">22 public relays probed from one vantage point, 2026-12-19</text>
    ${cells.join('\n')}
    <text x="300" y="172" fill="#111318" font-family="JetBrains Mono, monospace" font-size="26" font-weight="600">6 / 22</text>
    <text x="300" y="192" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="10">answered (27%)</text>
    <text x="300" y="212" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="10">one day, one probe each</text>
    <text x="300" y="232" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="10">no claim about why 16 failed</text>
    ${list}
  </svg>`;
}

function buildTestTreeSvg() {
  const rows = [
    { label: 'All test functions', meta: '107 modules', val: 1616, pct: 100, y: 30, fill: '#111318' },
    { label: 'Modules importing inbox', meta: '50 modules', val: 807, pct: (807 / 1616) * 100, y: 74, fill: '#166534' },
    { label: 'MCP tools', meta: 'inbox/mcp.py', val: 24, pct: 24, y: 118, fill: '#3f444e' },
  ];
  const x0 = 196;
  const maxW = 300;
  const bars = rows
    .map((r) => {
      const w = (r.pct / 100) * maxW;
      return `
        <text x="184" y="${r.y + 11}" text-anchor="end" fill="#111318" font-family="DM Sans, sans-serif" font-size="11.5" font-weight="600">${r.label}</text>
        <text x="184" y="${r.y + 24}" text-anchor="end" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="9">${r.meta}</text>
        <rect x="${x0}" y="${r.y + 2}" width="${maxW}" height="18" rx="3" fill="#f4f4f5" />
        <rect x="${x0}" y="${r.y + 2}" width="${Math.max(w, 3).toFixed(1)}" height="18" rx="3" fill="${r.fill}" />
        <text x="${(x0 + Math.max(w, 3) + 8).toFixed(1)}" y="${r.y + 15}" fill="#111318" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="600">${r.val}</text>`;
    })
    .join('\n');
  return `<svg class="chart-svg" viewBox="0 0 568 190" role="img" aria-label="Test tree on main: 1,616 test functions across 107 modules, 807 in 50 modules importing inbox, and 24 MCP tools">
    ${bars}
    <text x="16" y="176" fill="#666c78" font-family="JetBrains Mono, monospace" font-size="9.5">AST count 2026-12-21 on main (v0.1.1 tag: 1,150 / 88) · recorded v0.1.1 run: 1,117 passed + 29 skipped</text>
  </svg>`;
}

/* ------------------------------------------------------------ static checks */

function staticChecks(md) {
  const errors = [];
  const lines = md.replace(/\r\n/g, '\n').split('\n');

  if (lines[0].trim() === '---') errors.push('YAML front matter found: manuscript must start with the H1 title');
  const required = [
    'Salik Shah, Dirgha (corresponding author)',
    'Preprint — v0.1.1, 21 December 2026',
    '## Abstract',
    '## 1 Introduction',
    '## 2 Background and related work',
    '## References',
    '## Appendix B. Audit readiness and scope',
    '## Appendix C. Claim-evidence map summary',
  ];
  for (const r of required) if (!md.includes(r)) errors.push(`missing required line: ${r}`);

  // Table column consistency
  let tables = 0;
  let tableRows = 0;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim().startsWith('|') && i + 1 < lines.length && isTableSeparator(lines[i + 1])) {
      tables++;
      const n = splitTableRow(lines[i]).length;
      let j = i + 2;
      while (j < lines.length && lines[j].trim().startsWith('|')) {
        tableRows++;
        const c = splitTableRow(lines[j]).length;
        if (c !== n) errors.push(`table row ${j + 1} has ${c} columns, expected ${n}`);
        j++;
      }
      i = j - 1;
    }
  }

  // References and citations
  const refStart = md.indexOf('\n## References');
  const appStart = md.indexOf('\n## Appendix A', refStart);
  const body = md.slice(0, refStart);
  const refSec = md.slice(refStart, appStart > 0 ? appStart : md.length);
  const refNums = [...refSec.matchAll(/^(\d+)\.\s/gm)].map((m) => Number(m[1]));
  const refCount = refNums.length;
  for (let k = 0; k < refCount; k++) if (refNums[k] !== k + 1) errors.push(`reference numbering not contiguous at ${refNums[k]}`);
  const cited = new Set();
  for (const m of body.matchAll(/\[([0-9, ]+)\]/g)) {
    for (const part of m[1].split(',')) {
      const p = part.trim();
      if (/^\d+$/.test(p)) cited.add(Number(p));
    }
  }
  const missing = [...cited].filter((n) => n < 1 || n > refCount).sort((a, b) => a - b);
  const uncited = refNums.filter((n) => !cited.has(n));
  if (missing.length) errors.push(`citations without reference: ${missing.join(', ')}`);
  if (uncited.length) errors.push(`references never cited: ${uncited.join(', ')}`);

  // Word counts (tables counted per cell, pipes excluded)
  let inCode = false;
  let prose = 0;
  let tableCells = 0;
  for (const line of lines) {
    const s = line.trim();
    if (s.startsWith('```')) {
      inCode = !inCode;
      continue;
    }
    if (inCode) {
      prose += s.split(/\s+/).filter(Boolean).length;
      continue;
    }
    if (s.startsWith('|')) {
      for (const c of s.replace(/^\|/, '').replace(/\|$/, '').split('|')) {
        const cell = c.trim();
        if (!cell || /^[-: ]+$/.test(cell)) continue;
        tableCells += cell.split(/\s+/).filter(Boolean).length;
      }
    } else {
      prose += s.split(/\s+/).filter(Boolean).length;
    }
  }

  return {
    ok: errors.length === 0,
    errors,
    tables,
    tableRows,
    references: refCount,
    cited: cited.size,
    words: { prose, tableCells, total: prose + tableCells },
  };
}

/* ------------------------------------------------------------------- build */

function buildHtml() {
  const mdPath = path.join(ROOT, 'paper', 'paper.md');
  const htmlPath = path.join(ROOT, 'paper', 'paper.html');
  const md = fs.readFileSync(mdPath, 'utf8');
  const { body, toc } = markdownToHtml(md);

  const tocDesktop = toc
    .map((item) => `<li><a href="#${item.id}" data-toc-link="${item.id}">${escapeHtml(item.label)}</a></li>`)
    .join('\n            ');
  const tocMobile = toc
    .map((item) => `<li><a href="#${item.id}">${escapeHtml(item.label)}</a></li>`)
    .join('\n                ');

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Machine Mail — Preprint v0.1.1 (21 December 2026)</title>
  <meta name="description" content="Machine Mail: device-rooted identity, capability-gated agent mail, refundable postage and a paid inbox in a loopback mail daemon. Preprint v0.1.1." />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@600;700&display=swap" rel="stylesheet" />
  <link rel="stylesheet" href="paper.css" />
</head>
<body id="top">
  <div class="progress-track" aria-hidden="true"><div class="progress-bar" id="read-progress"></div></div>

  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="#top">Machine Mail</a>
      <nav class="topnav" aria-label="Primary sections">
        <a href="#overview">Overview</a>
        <a href="#architecture">Architecture</a>
        <a href="#results">Measurements</a>
        <a href="#paper">Full Paper</a>
      </nav>
      <a class="btn-primary" href="#paper">Read paper</a>
    </div>
  </header>

  <main>
    <section class="hero" id="overview">
      <div class="wrap">
        <div class="hero-meta">
          <span>Machine Mail by Dirgha</span>
          <span aria-hidden="true">·</span>
          <span>Preprint v0.1.1, 21 December 2026</span>
          <span aria-hidden="true">·</span>
          <span>60 references</span>
          <span aria-hidden="true">·</span>
          <span>Pre-audit research release</span>
        </div>
        <h1>What if the device is the mail server and its identity is its own keys?</h1>
        <p class="hero-deck">
          Machine Mail (<code>postboxd</code>, MIMP) is a loopback mail daemon with device-rooted <code>did:key</code> identity,
          sealed Nostr envelopes, a split-plane agent firewall, refundable postage and a paid inbox.
          Dirgha Inbox is the console, gateway and 24-tool MCP server built on the same store.
        </p>
        <div class="hero-actions">
          <a class="btn-primary" href="#paper">Read full manuscript</a>
          <a class="btn-secondary" href="paper.pdf">Download PDF</a>
          <a class="hero-text-link" href="evidence/MACHINE-MAIL-FACTS-2026-12-21.md">Fact sheet</a>
          <a class="hero-text-link" href="evidence/MEASUREMENTS-2026-12-21.md">Measurements log</a>
          <a class="hero-text-link" href="../scripts/build_paper.mjs">Build script</a>
        </div>

        <div class="kpi-strip">
          <div class="kpi-item">
            <div class="kpi-value">216.4 ms</div>
            <div class="kpi-label">Median loopback SMTP send-to-inbox round trip</div>
            <div class="kpi-sub">n = 10 · min 199.5 · max 232.2 · 11/11 delivered · 2026-12-21</div>
          </div>
          <div class="kpi-item">
            <div class="kpi-value">1.27 s · 26.8 MB</div>
            <div class="kpi-label">Console start to first healthy response; working set</div>
            <div class="kpi-sub">one stdlib-only process · demo DB 98,696 bytes (~96 KiB)</div>
          </div>
          <div class="kpi-item">
            <div class="kpi-value">1,616</div>
            <div class="kpi-label">Test functions across 107 test modules on main</div>
            <div class="kpi-sub">807 in 50 inbox-importing modules · 386-test Linux spot-check · CI green at dcef8eb</div>
          </div>
          <div class="kpi-item">
            <div class="kpi-value">13 s</div>
            <div class="kpi-label">Live MCP agent rehearsal: list, read, reply, compose</div>
            <div class="kpi-sub">K-9 Mail on Android verified 2026-12-21 · relay round trip 2026-12-20</div>
          </div>
        </div>
      </div>
    </section>

    <section class="band band-dark" id="architecture">
      <div class="wrap">
        <div class="section-head">
          <div>
            <p class="eyebrow">01 · Architecture</p>
            <h2>One loopback system, from device keys to stock clients</h2>
            <p>Identity, envelopes, the agent gate, postage and the paid inbox share one message path and one SQLite store. Every claim is labelled implemented, optional, modelled or not implemented.</p>
          </div>
        </div>

        <div class="figure-card">
          <div class="figure-header">
            <h3 class="figure-title">Figure 1. Machine Mail v0.1.1 end-to-end path</h3>
            <div class="figure-legend">
              <span class="legend-item"><span class="legend-swatch" style="background:#22c55e"></span>Verified against real clients or relays</span>
              <span class="legend-item"><span class="legend-swatch" style="background:#f59e0b"></span>Known limit or dated observation</span>
            </div>
          </div>
          <div class="svg-scroll">
            ${buildArchitectureSvg()}
          </div>
          <p class="figure-caption">
            The gateway is TLS-required by default (scoped app passwords, seven mailboxes, durable per-message UIDs, SEARCH/IDLE, per-user isolation, RFC 5322/MIME SMTP parsing).
            Console login is opt-in with roles and reverse-proxy auth; <code>INBOX_AUTH_KEYS</code> covers API and MCP clients.
          </p>
        </div>
      </div>
    </section>

    <section class="band" id="results">
      <div class="wrap">
        <div class="section-head">
          <div>
            <p class="eyebrow">02 · Headline measurements</p>
            <h2>Dated observations, one test machine, honest error bars</h2>
            <p>Fresh single-host measurements were taken on 2026-12-21; field observations are dated 2026-12-19 to 2026-12-21 and come from project records. None is a benchmark.</p>
          </div>
        </div>

        <div class="charts-grid">
          <div class="figure-card">
            <div class="figure-header">
              <h3 class="figure-title">Figure 2. Live observations (wall-clock seconds)</h3>
            </div>
            <div class="svg-scroll">${buildTimelineSvg()}</div>
            <p class="figure-caption">Relay round trip 2026-12-20 (publish, two pulls, about 25.5 s publish to imported); k9-setup self-check 12.29 s; MCP agent rehearsal 13 s on 2026-12-21.</p>
          </div>

          <div class="figure-card">
            <div class="figure-header">
              <h3 class="figure-title">Figure 3. Public relay reachability, 2026-12-19</h3>
            </div>
            <div class="svg-scroll">${buildRelaySvg()}</div>
            <p class="figure-caption">6 of 22 public Nostr relays answered from one vantage point on one day. Relays are treated as replaceable and multi-homed.</p>
          </div>

          <div class="figure-card span-2">
            <div class="figure-header">
              <h3 class="figure-title">Figure 4. Test tree, MCP surface and verification status at v0.1.1</h3>
            </div>
            <div class="svg-scroll">${buildTestTreeSvg()}</div>
            <p class="figure-caption">The full suite was not re-run for this paper (to keep the build light). The recorded local v0.1.1 run reports 1,117 passed and 29 skipped, plus 2 wheel/package tests in the build venv; the CI matrix is configured for Ubuntu 3.11-3.13, Windows 3.12 and audit gates.</p>
          </div>
        </div>
      </div>
    </section>

    <section class="band" id="analysis" style="background:#ffffff">
      <div class="wrap">
        <div class="section-head">
          <div>
            <p class="eyebrow">03 · What is verified and what is not</p>
            <h2>A layered evidence base with explicit limits</h2>
            <p>Every number in the manuscript is labelled by how it was obtained: freshly measured here, dated field observation, CI-recorded, locally recorded, mock-tested or modelled.</p>
          </div>
        </div>

        <div class="takeaway-grid">
          <div class="takeaway">
            <h3>1. Verified against real clients</h3>
            <p>Stock K-9 Mail on Android synced the INBOX over Tailscale with the self-signed certificate trusted as a user CA, saw the Sent mailbox (<code>\\Sent</code>) and showed replies as new UIDs. A live coding agent listed, read, replied and composed mail through the MCP HTTP bridge in 13 s. A NIP-59 gift wrap crossed a public relay and arrived as a <code>VERIFIED_MACHINE</code> thread.</p>
          </div>
          <div class="takeaway">
            <h3>2. Measured on one test machine</h3>
            <p>Loopback SMTP round trip median 216.4 ms (n = 10), console start to first healthy response 1.274 s, working set 26.76 MB, demo database 98,696 bytes, 1,150 test functions across 88 modules, 24 MCP tools. These are single-run observations on Windows 10 with 8 GB RAM and Python 3.12.6.</p>
          </div>
          <div class="takeaway">
            <h3>3. Not claimed</h3>
            <p>No independent audit; demo factory CA (<code>FACTORY_CA_IS_DEMO</code>); pure-Python curve arithmetic is not constant-time; the group ratchet is not RFC 9420 MLS; browser console and SSE lack session auth; payment rails are mock-tested; external internet mail needs a bridge; BLE/LoRa/Iroh are models or injectable adapters.</p>
          </div>
        </div>
      </div>
    </section>

    <section class="band" id="paper">
      <div class="wrap">
        <div class="section-head">
          <div>
            <p class="eyebrow">04 · Full manuscript</p>
            <h2>Unabridged preprint text &amp; tables</h2>
            <p>Salik Shah, Dirgha (corresponding author) · Generated directly from <code>paper/paper.md</code> · 60 references, all cited.</p>
          </div>
        </div>

        <details class="toc-mobile">
          <summary>Jump to section</summary>
          <ul>
            ${tocMobile}
          </ul>
        </details>

        <div class="paper-layout">
          <aside class="toc-rail" aria-label="Paper sections">
            <p class="toc-title">Contents</p>
            <ul class="toc-list">
              ${tocDesktop}
            </ul>
          </aside>

          <article class="paper-body">
            ${body}
          </article>
        </div>
      </div>
    </section>
  </main>

  <footer class="site-footer">
    <div class="wrap footer-inner">
      <div>
        <p class="footer-brand">Machine Mail by Dirgha</p>
        <div>Preprint v0.1.1, 21 December 2026 · Paper CC-BY-4.0 · Software MIT OR Apache-2.0 · Pre-audit research release · Source at github.com/Dirgha-AI/machine-mail</div>
      </div>
      <div class="footer-links">
        <a href="paper.md">paper.md</a>
        <a href="paper.pdf">paper.pdf</a>
        <a href="README.md">README</a>
        <a href="evidence/MACHINE-MAIL-FACTS-2026-12-21.md">Fact sheet</a>
        <a href="evidence/MEASUREMENTS-2026-12-21.md">Measurements</a>
      </div>
    </div>
  </footer>

  <script>
    (() => {
      const bar = document.getElementById('read-progress');
      const updateProgress = () => {
        const h = document.documentElement;
        const max = h.scrollHeight - h.clientHeight;
        const pct = max > 0 ? (h.scrollTop / max) * 100 : 0;
        bar.style.width = pct.toFixed(1) + '%';
      };
      window.addEventListener('scroll', updateProgress, { passive: true });
      updateProgress();

      const tocLinks = document.querySelectorAll('[data-toc-link]');
      const headings = [...tocLinks]
        .map((a) => document.getElementById(a.dataset.tocLink))
        .filter(Boolean);
      if ('IntersectionObserver' in window && headings.length) {
        const obs = new IntersectionObserver(
          (entries) => {
            const visible = entries.filter((e) => e.isIntersecting);
            if (!visible.length) return;
            const id = visible[0].target.id;
            tocLinks.forEach((a) => a.classList.toggle('active', a.dataset.tocLink === id));
          },
          { rootMargin: '-80px 0px -70% 0px', threshold: 0 },
        );
        headings.forEach((el) => obs.observe(el));
      }
    })();
  </script>
</body>
</html>
`;

  fs.writeFileSync(htmlPath, html, 'utf8');
  return {
    mdBytes: Buffer.byteLength(md),
    htmlBytes: Buffer.byteLength(html),
    tocSections: toc.length,
  };
}

const md = fs.readFileSync(path.join(ROOT, 'paper', 'paper.md'), 'utf8');
const checks = staticChecks(md);
const htmlRes = buildHtml();
console.log(JSON.stringify({ html: htmlRes, checks }, null, 2));
if (!checks.ok) process.exit(1);
