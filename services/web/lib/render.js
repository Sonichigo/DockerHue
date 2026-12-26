// Server-rendered HTML. Every value is escaped; only policy-approved #RRGGBB
// colours ever reach a style attribute. public/app.js mirrors tile() for
// live updates, using textContent instead of HTML.
const HEX_COLOR = /^#[0-9a-fA-F]{6}$/;

const escapeHtml = (value) =>
  String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function describe(h) {
  if (h.ok) return `${h.color} · ${h.host}`;
  if (h.state === "denied") return `denied · ${(h.rules || []).join(" · ")}`;
  if (h.state === "down") return `down · ${h.error}`;
  return "waiting for first answer";
}

const tile = (h) => {
  const cls = h.ok ? "tile" : `tile ${escapeHtml(h.state || "pending")}`;
  const style = h.ok && HEX_COLOR.test(h.color) ? ` style="background:${h.color}"` : "";
  return `<div class="${cls}" data-name="${escapeHtml(h.name)}"${style}>
  <div class="lang">${escapeHtml(h.lang || h.name)}</div>
  <div class="meta">${escapeHtml(describe(h))}</div></div>`;
};

const shell = (title, body, script) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/style.css">
<script src="/${script}" defer></script>
</head>${body}</html>`;

const page = (hues, denials = []) =>
  shell(
    "dockerhue",
    `<body class="wall">
<div id="flash" role="alert" aria-live="assertive"></div>
<header><h1>dockerhue</h1>
<p id="summary">${hues.filter((h) => h.ok).length}/${hues.length} containers answering</p>
<p class="hint">Phones: open <code>/phone</code> · agents: MCP at <code>/mcp</code> · <span id="live">connecting…</span></p></header>
<main id="grid" class="grid">
${hues.map(tile).join("\n")}
</main>
<section class="log"><h2>Policy denials</h2>
<ol id="denials">${denials.map((d) => `<li>${escapeHtml(`${d.at} · ${d.service} · ${d.source} · ${d.rules.join(" · ")}`)}</li>`).join("")}</ol>
</section>
</body>`,
    "app.js",
  );

const phonePage = () =>
  shell(
    "dockerhue · your colour",
    `<body class="phone">
<div id="flash" role="alert" aria-live="assertive"></div>
<main id="screen">
<div id="lang">…</div>
<div id="detail">finding your colour</div>
</main>
</body>`,
    "phone.js",
  );

module.exports = { HEX_COLOR, escapeHtml, tile, page, phonePage };
