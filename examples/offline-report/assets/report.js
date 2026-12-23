
(() => {
  "use strict";
  // The page is complete without this script. It adds filters and keyboard navigation.
  const RANK = ["info", "low", "medium", "high", "critical"];
  const form = document.getElementById("filters");
  const status = document.getElementById("status");
  const empty = document.getElementById("empty");
  const dialog = document.getElementById("keys");
  const singleKeys = document.getElementById("keys-on");
  const index = document.querySelector("table.index");
  const sections = [...document.querySelectorAll("section.case")];
  const findings = [...document.querySelectorAll("article.finding")];
  const rows = new Map([...index.querySelectorAll("tr[data-finding]")].map((row) => [row.dataset.finding, row]));
  const hits = [...document.querySelectorAll("[data-findings]")].map((el) => [el, el.dataset.findings.split(" ")]);
  const severity = new Map(findings.map((f) => [f.id, f.dataset.severity]));
  const haystack = new Map(
    findings.map((f) => [f.id, `${f.textContent} ${rows.get(f.id).textContent}`.toLowerCase()]),
  );

  const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const visible = () => findings.filter((f) => !f.hidden);

  function apply() {
    const want = Object.fromEntries(new FormData(form));
    const text = want.q.trim().toLowerCase();
    const narrowed = Boolean(want.rule || want.severity || text);
    for (const f of findings) {
      f.hidden = !(
        (!want.case || f.dataset.case === want.case) &&
        (!want.rule || f.dataset.rule === want.rule) &&
        (!want.severity || f.dataset.severity === want.severity) &&
        (!text || haystack.get(f.id).includes(text))
      );
      rows.get(f.id).hidden = f.hidden;
    }
    const shown = visible();
    const ids = new Set(shown.map((f) => f.id));
    for (const [el, all] of hits) {
      const left = all.filter((id) => ids.has(id)).map((id) => severity.get(id));
      if (left.length) el.dataset.sev = left.reduce((a, b) => (RANK.indexOf(b) > RANK.indexOf(a) ? b : a));
      else delete el.dataset.sev;
    }
    for (const s of sections) {
      const inCase = !want.case || s.dataset.case === want.case;
      s.hidden = !inCase || (narrowed && !shown.some((f) => f.dataset.case === s.dataset.case));
    }
    const open = sections.filter((s) => !s.hidden).length;
    index.hidden = shown.length === 0;
    empty.hidden = open > 0;
    status.textContent =
      `Showing ${shown.length} of ${count(findings.length, "finding")} ` +
      `in ${open} of ${count(sections.length, "diff")}.`;
  }

  function clear() {
    form.reset();
    apply();
  }

  function step(delta) {
    const shown = visible();
    if (!shown.length) return;
    const here = document.activeElement.closest("article.finding") || document.querySelector("article.finding:target");
    const at = shown.indexOf(here);
    const next = at < 0 ? (delta > 0 ? 0 : shown.length - 1) : (at + delta + shown.length) % shown.length;
    shown[next].focus({ preventScroll: true });
    shown[next].scrollIntoView({ block: "center" });
  }

  form.addEventListener("input", apply);
  form.addEventListener("submit", (event) => event.preventDefault());
  document.getElementById("clear").addEventListener("click", clear);
  document.getElementById("keys-open").addEventListener("click", () => dialog.showModal());

  document.addEventListener("keydown", (event) => {
    if (event.ctrlKey || event.metaKey || event.altKey || event.isComposing || dialog.open) return;
    if (event.key === "Escape") {
      if (!event.target.closest("select")) clear(); // in a select, Esc only closes its list
      return;
    }
    if (!singleKeys.checked || event.target.closest("input, select, textarea")) return;
    const action = {
      j: () => step(1),
      k: () => step(-1),
      "/": () => form.elements.q.focus(),
      "?": () => dialog.showModal(),
    }[event.key];
    if (action) {
      event.preventDefault();
      action();
    }
  });

  // A link to a finding must work even when a filter hides it.
  window.addEventListener("hashchange", () => {
    const target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (target && target.closest("[hidden]")) {
      clear();
      target.scrollIntoView();
    }
  });

  form.hidden = false;
  apply();
})();
