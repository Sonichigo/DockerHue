// Wall: live tiles over Server-Sent Events, red flash on every policy denial.
// Uses textContent only; colours are applied only if they are #RRGGBB.
(() => {
  "use strict";
  const HEX = /^#[0-9a-fA-F]{6}$/;
  const grid = document.getElementById("grid");
  const summary = document.getElementById("summary");
  const log = document.getElementById("denials");
  const banner = document.getElementById("flash");
  const live = document.getElementById("live");
  let flashTimer;

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  function describe(h) {
    if (h.ok) return `${h.color} · ${h.host}`;
    if (h.state === "denied") return `denied · ${(h.rules || []).join(" · ")}`;
    if (h.state === "down") return `down · ${h.error}`;
    return "waiting for first answer";
  }

  function tile(h) {
    const node = el("div", h.ok ? "tile" : `tile ${h.state || "pending"}`);
    node.dataset.name = h.name;
    if (h.ok && HEX.test(h.color)) node.style.background = h.color;
    node.append(el("div", "lang", h.lang || h.name), el("div", "meta", describe(h)));
    return node;
  }

  function renderHues(hues) {
    grid.replaceChildren(...hues.map(tile));
    summary.textContent = `${hues.filter((h) => h.ok).length}/${hues.length} containers answering`;
  }

  function logLine(d) {
    return el("li", "", `${d.at} · ${d.service} · ${d.source} · ${d.rules.join(" · ")}`);
  }

  function flash(d) {
    banner.textContent = `DENIED · ${d.service}${d.source === "mcp" ? " (MCP tool call)" : ""} · ${d.rules.join(" · ")}`;
    document.body.classList.add("flash");
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => document.body.classList.remove("flash"), 1800);
    log.prepend(logLine(d));
    while (log.children.length > 50) log.lastChild.remove();
  }

  const events = new EventSource("/events");
  events.addEventListener("hues", (e) => renderHues(JSON.parse(e.data)));
  events.addEventListener("denials", (e) => log.replaceChildren(...JSON.parse(e.data).map(logLine)));
  events.addEventListener("denial", (e) => flash(JSON.parse(e.data)));
  events.onopen = () => (live.textContent = "live");
  events.onerror = () => (live.textContent = "reconnecting…");
})();
