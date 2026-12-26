// Phone: one colour per visitor. The gateway hashes a random per-device seed
// to pick a language (GET /assign), the choice lands in the URL as #/<lang>,
// and the screen follows that container live. Any policy denial anywhere
// flashes every phone red.
(() => {
  "use strict";
  const HEX = /^#[0-9a-fA-F]{6}$/;
  const screen = document.getElementById("screen");
  const langEl = document.getElementById("lang");
  const detail = document.getElementById("detail");
  const banner = document.getElementById("flash");
  let mine = null;
  let latest = [];
  let flashTimer;

  // crypto.randomUUID needs a secure context; phones on http://<lan-ip> are not.
  function newSeed() {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function seed() {
    let s = null;
    try {
      s = localStorage.getItem("dockerhue.seed");
    } catch {}
    if (!s) {
      s = newSeed();
      try {
        localStorage.setItem("dockerhue.seed", s);
      } catch {}
    }
    return s;
  }

  async function pickLanguage() {
    const fromHash = location.hash.match(/^#\/([a-z0-9-]{1,32})$/);
    if (fromHash) return fromHash[1];
    const res = await fetch(`/assign?seed=${encodeURIComponent(seed())}`);
    const { lang } = await res.json();
    history.replaceState(null, "", `#/${lang}`);
    return lang;
  }

  function paint() {
    const h = latest.find((x) => x.name === mine);
    document.body.classList.remove("denied", "waiting");
    langEl.textContent = mine || "…";
    if (!h) {
      screen.style.background = "";
      document.body.classList.add("waiting");
      detail.textContent = mine ? `${mine} is not part of this stack` : "finding your colour";
    } else if (h.ok && HEX.test(h.color)) {
      screen.style.background = h.color;
      detail.textContent = `${h.color} · served by container ${h.host}`;
    } else if (h.state === "denied") {
      screen.style.background = "#2a1414";
      document.body.classList.add("denied");
      detail.textContent = `your colour was blocked by policy: ${(h.rules || []).join(" · ")}`;
    } else {
      screen.style.background = "";
      document.body.classList.add("waiting");
      detail.textContent = h.state === "down" ? `${mine} is down` : "waiting for first answer";
    }
  }

  function flash(d) {
    banner.textContent = `DENIED · ${d.service} · ${d.rules[0]}`;
    document.body.classList.add("flash");
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => document.body.classList.remove("flash"), 1800);
    if (navigator.vibrate) navigator.vibrate(200);
  }

  async function start() {
    mine = await pickLanguage();
    document.title = `dockerhue · ${mine}`;
    paint();
    const events = new EventSource("/events");
    events.addEventListener("hues", (e) => {
      latest = JSON.parse(e.data);
      paint();
    });
    events.addEventListener("denial", (e) => flash(JSON.parse(e.data)));
  }

  window.addEventListener("hashchange", async () => {
    mine = await pickLanguage();
    paint();
  });
  start().catch((err) => (detail.textContent = `could not start: ${err.message}`));
})();
