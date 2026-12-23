// node browser_check.js [--shots DIR]
//
// Optional check of report.html in Chromium: filters, keyboard, layout, no network, and that what is
// on the screen matches reports/*.json. Needs `playwright` with a Chromium build; nothing else in this
// example does. Expected values come from the JSON files, never from the page.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright");

const PAGE = pathToFileURL(path.join(__dirname, "report.html")).href;
const at = process.argv.indexOf("--shots");
const shots = at > 0 ? path.resolve(process.argv[at + 1]) : null;
const WIDE = { width: 1440, height: 900 };

const config = JSON.parse(fs.readFileSync(path.join(__dirname, "cases.json"), "utf8"));
const truth = config.cases.flatMap(({ id }) => {
  const report = JSON.parse(fs.readFileSync(path.join(__dirname, "reports", `${id}.json`), "utf8"));
  return report.findings.map((f) => ({ ...f, case: id, id: `${id}-${f.fingerprint.slice(0, 12)}` }));
});
const ids = (list) => list.map((f) => f.id).sort();

const checks = [];
const check = (name, run, options = {}) => checks.push({ name, run, options });
const shown = (page) => page.locator("article.finding:visible").evaluateAll((all) => all.map((a) => a.id).sort());
const listed = (page) =>
  page.locator("table.index tr[data-finding]:visible").evaluateAll((all) => all.map((r) => r.dataset.finding).sort());
const focused = (page) => page.evaluate(() => document.activeElement.id || document.activeElement.name || "");

async function expectOnly(page, wanted, where) {
  assert.deepEqual(await shown(page), ids(wanted), `notes: ${where}`);
  assert.deepEqual(await listed(page), ids(wanted), `index: ${where}`);
  const coloured = await page.evaluate(() => {
    const out = new Set();
    for (const el of document.querySelectorAll("mark[data-sev]")) {
      if (el.checkVisibility()) el.dataset.findings.split(" ").forEach((id) => out.add(id));
    }
    return [...out].sort();
  });
  assert.deepEqual(coloured, ids(wanted), `marked code: ${where}`);
}

check("every finding is drawn on its JSON lines and columns", async (page) => {
  for (const f of truth) {
    const { path: file, start_line: first, end_line: last, start_column: from, end_column: to } = f.location;
    const seen = await page.evaluate(
      ([id, caseId, file]) => {
        const section = document.getElementById(caseId);
        const box = [...section.querySelectorAll(".file")].find((el) => el.dataset.path === file);
        const rows = [...box.querySelectorAll('.line[data-side="after"][data-sev]')].filter((row) =>
          row.dataset.findings.split(" ").includes(id),
        );
        const note = document.getElementById(id).getBoundingClientRect();
        const end = rows.at(-1).getBoundingClientRect();
        return {
          lines: rows.map((row) => Number(row.querySelector(".num").innerText)),
          code: rows.map((row) => [...row.querySelectorAll("mark")].map((m) => m.innerText).join("")),
          text: rows.map((row) => row.querySelector("code").textContent),
          gap: note.top - end.bottom,
        };
      },
      [f.id, f.case, file],
    );
    assert.deepEqual(seen.lines, Array.from({ length: last - first + 1 }, (_, i) => first + i));
    const start = [...seen.text[0]].slice(from - 1).join("");
    assert.ok(start.startsWith(seen.code[0]), `${f.id}: starts at column ${from}`);
    assert.equal(seen.code.at(-1), [...seen.text.at(-1)].slice(first === last ? from - 1 : 0, to - 1).join("").trimStart());
    assert.ok(seen.gap >= 0 && seen.gap < 24, `${f.id}: note is ${seen.gap}px below its last line`);
  }
});

check("each filter shows exactly the matching findings", async (page) => {
  await expectOnly(page, truth, "no filter");
  const values = (key) => [...new Set(truth.map(key))];
  const single = [
    ...config.cases.map((c) => ["case", c.id, (f) => f.case === c.id]),
    ...values((f) => f.rule_id).map((v) => ["rule", v, (f) => f.rule_id === v]),
    ...values((f) => f.severity).map((v) => ["severity", v, (f) => f.severity === v]),
  ];
  for (const [name, value, test] of single) {
    await page.selectOption(`select[name=${name}]`, value);
    const wanted = truth.filter(test);
    await expectOnly(page, wanted, `${name}=${value}`);
    assert.match(await page.locator("#status").innerText(), new RegExp(`^Showing ${wanted.length} of ${truth.length} `));
    await page.selectOption(`select[name=${name}]`, "");
  }
  await page.selectOption("select[name=rule]", "ADG002");
  await page.selectOption("select[name=severity]", "medium");
  const both = truth.filter((f) => f.rule_id === "ADG002" && f.severity === "medium");
  await expectOnly(page, both, "rule and severity");
  const sections = await page.locator("section.case:visible").evaluateAll((all) => all.map((s) => s.id));
  assert.deepEqual(sections, [...new Set(both.map((f) => f.case))]);
  await page.click("#clear");
  await expectOnly(page, truth, "after Clear filters");
});

check("a reload does not leave a filter that is shown but not applied", async (page, requests) => {
  await page.selectOption("select[name=severity]", "medium");
  await page.reload();
  assert.equal(await page.inputValue("select[name=severity]"), "");
  await expectOnly(page, truth, "after reload");
  requests.splice(1); // the reload itself
});

check("text filter, no match, and the clean diff", async (page) => {
  await page.fill("input[name=q]", "SUPPRESS(");
  await expectOnly(page, truth.filter((f) => f.message.includes("suppress(")), "text");
  await page.fill("input[name=q]", "no such text");
  await expectOnly(page, [], "no match");
  assert.ok(await page.locator("#empty").isVisible());
  await page.keyboard.press("Escape");
  await expectOnly(page, truth, "after Escape");
  await page.selectOption("select[name=case]", "clean-control");
  assert.ok(await page.locator("#clean-control .none").isVisible());
  assert.ok(await page.locator("#empty").isHidden());
});

check("keyboard only", async (page) => {
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.className), "skip");
  await page.keyboard.press("Enter");
  assert.equal(await focused(page), "findings");
  const order = await page.locator("article.finding").evaluateAll((all) => all.map((a) => a.id));
  for (const id of [...order, order[0]]) {
    await page.keyboard.press("j");
    assert.equal(await focused(page), id);
    await page.waitForFunction((i) => {
      const box = document.getElementById(i).getBoundingClientRect();
      return box.top >= 0 && box.bottom <= innerHeight;
    }, id);
  }
  await page.keyboard.press("k");
  assert.equal(await focused(page), order.at(-1));
  await page.keyboard.press("/");
  assert.equal(await focused(page), "q");
  await page.keyboard.type("jk?/");
  assert.equal(await page.inputValue("input[name=q]"), "jk?/", "shortcuts are off while typing");
  await page.keyboard.press("Escape");
  assert.equal(await page.inputValue("input[name=q]"), "");
  await page.focus("select[name=severity]");
  await page.keyboard.press("m"); // native type-ahead, not a shortcut
  await page.waitForFunction(() => document.querySelector("select[name=severity]").value === "medium");
  await expectOnly(page, truth.filter((f) => f.severity === "medium"), "select by typing");
  await page.focus("#keys-open");
  await page.keyboard.press("Escape");
  await expectOnly(page, truth, "Escape on a button");
  await page.keyboard.press("?");
  assert.ok(await page.locator("#keys").isVisible());
  await page.uncheck("#keys-on");
  await page.keyboard.press("Escape");
  assert.ok(await page.locator("#keys").isHidden());
  assert.equal(await focused(page), "keys-open", "focus returns to the page");
  await page.keyboard.press("j");
  assert.equal(await focused(page), "keys-open", "single-key shortcuts can be turned off");
});

check("every control is reachable with Tab and shows focus", async (page) => {
  const seen = [];
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press("Tab");
    const now = await page.evaluate(() => {
      const el = document.activeElement;
      if (el === document.body) return null;
      const style = getComputedStyle(el);
      return { key: el.id || el.name || el.getAttribute("href") || el.type || el.tagName, outline: style.outlineStyle };
    });
    if (!now) break;
    assert.notEqual(now.outline, "none", `${now.key} has no focus outline`);
    seen.push(now.key);
  }
  for (const key of ["case", "rule", "severity", "q", "clear", "keys-open", "SUMMARY"]) assert.ok(seen.includes(key), key);
  for (const f of truth) assert.ok(seen.includes(`#${f.id}`), f.id);
});

check("a link to a finding works while a filter hides it", async (page) => {
  const target = truth.find((f) => f.severity === "high");
  await page.selectOption("select[name=severity]", "medium");
  await page.evaluate((id) => (location.hash = id), target.id);
  await page.waitForFunction((id) => document.getElementById(id).checkVisibility(), target.id);
  await expectOnly(page, truth, "filters cleared");
});

for (const width of [320, 390, 768, 960, 1024, 1440]) {
  check(
    `layout at ${width}px`,
    async (page) => {
      const layout = await page.evaluate(() => {
        const y = (el) => el.getBoundingClientRect().top;
        const change = [...document.querySelectorAll(".chunk.change")].find((c) => c.querySelector(".del") && c.querySelector(".add"));
        const [before, after] = change.children;
        const pairs = [...document.querySelectorAll(".chunk.same")].flatMap((c) => {
          const left = [...c.children[0].querySelectorAll(".line")];
          const right = [...c.children[1].querySelectorAll(".line")];
          return left.map((el, i) => Math.abs(y(el) - y(right[i])));
        });
        return {
          overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
          sideBySide: y(before) === y(after),
          stacked: before.getBoundingClientRect().bottom <= y(after),
          repeated: [...document.querySelectorAll(".chunk.same .before")].some((el) => el.checkVisibility()),
          skew: Math.max(...pairs),
          small: [...document.querySelectorAll("button, select, input[type=search]")]
            .filter((el) => el.checkVisibility() && el.getBoundingClientRect().height < 40).length,
        };
      });
      assert.equal(layout.overflow, 0, "horizontal scroll");
      assert.equal(layout.small, 0, "controls lower than 40px");
      const wide = width > 960;
      assert.equal(layout.sideBySide, wide);
      assert.equal(layout.stacked, !wide);
      assert.equal(layout.repeated, wide, "unchanged code is repeated only side by side");
      if (wide) assert.ok(layout.skew < 1, `unchanged lines are ${layout.skew}px apart`);
    },
    { viewport: { width, height: 900 } },
  );
}

check(
  "complete without JavaScript",
  async (page) => {
    assert.equal(await page.locator("article.finding:visible").count(), truth.length);
    assert.equal(await page.locator("section.case:visible").count(), config.cases.length);
    assert.ok(await page.locator("#filters").isHidden());
  },
  { javaScriptEnabled: false },
);

check("the policy stops a request if one is ever added", async (page, requests) => {
  // Count connections at a local server. A page without the policy shows that the server would notice.
  let hits = 0;
  const server = http.createServer((_, response) => response.end(String(++hits)));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const load = (target) =>
    target.evaluate(
      (src) =>
        new Promise((resolve) => {
          const image = new Image();
          image.onerror = image.onload = resolve;
          image.src = src;
        }),
      `http://127.0.0.1:${server.address().port}/pixel.png`,
    );
  try {
    await load(page);
    assert.equal(hits, 0, "the report reached the server");
    const bare = await page.context().newPage();
    await load(bare);
    assert.equal(hits, 1, "the control page did not reach the server");
  } finally {
    server.close();
  }
  requests.splice(1); // Playwright also lists the blocked attempt
});

async function screenshots(browser) {
  fs.mkdirSync(shots, { recursive: true });
  const take = async (name, options, prepare, clip = {}) => {
    const context = await browser.newContext({ deviceScaleFactor: 2, reducedMotion: "reduce", ...options });
    const page = await context.newPage();
    await page.goto(PAGE);
    if (prepare) await prepare(page);
    await page.screenshot({ path: path.join(shots, `${name}.png`), ...clip });
    await context.close();
  };
  const high = truth.find((f) => f.location.end_line > f.location.start_line);
  const phone = { viewport: { width: 390, height: 844 } };
  await Promise.all([
    take("1-overview", { viewport: WIDE }),
    take("2-before-after", { viewport: WIDE }, (p) => p.evaluate((id) => document.getElementById(id).scrollIntoView({ block: "center" }), high.id)),
    take("3-filter-medium", { viewport: WIDE }, (p) => p.selectOption("select[name=severity]", "medium")),
    take("4-dark", { viewport: WIDE, colorScheme: "dark" }, async (p) => { await p.keyboard.press("j"); await p.keyboard.press("j"); }),
    take("5-phone", phone, (p) => p.evaluate((id) => document.getElementById(id).scrollIntoView({ block: "center" }), high.id)),
    take("6-phone-overview", phone),
    take("7-full-page", { viewport: WIDE, deviceScaleFactor: 1 }, null, { fullPage: true }),
  ]);
}

(async () => {
  const browser = await chromium.launch();
  const run = async ({ name, run: body, options }) => {
    const context = await browser.newContext({ viewport: WIDE, reducedMotion: "reduce", ...options });
    const page = await context.newPage();
    const requests = [];
    const errors = [];
    page.on("request", (r) => r.url() === "data:," || requests.push(r.url()));
    page.on("pageerror", (e) => errors.push(e.message));
    try {
      await page.goto(PAGE);
      await body(page, requests);
      assert.deepEqual(requests, [PAGE], "the page made a request");
      assert.deepEqual(errors, [], "script errors");
      return `ok    ${name}`;
    } catch (error) {
      process.exitCode = 1;
      return `FAIL  ${name}\n      ${error.message.replaceAll("\n", "\n      ")}`;
    } finally {
      await context.close();
    }
  };
  for (const line of await Promise.all(checks.map(run))) console.log(line);
  if (shots) await screenshots(browser);
  console.log(`browser ${browser.version()}: ${process.exitCode ? "FAILED" : `${checks.length} checks passed`}`);
  await browser.close();
})();
