// Launched only by the loopback integration test. No saved credentials or traces.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const bin = process.env.PATH.split(":").find(
  (dir) =>
    dir.endsWith("/node_modules/.bin") &&
    existsSync(join(dir, "../playwright")) &&
    existsSync(join(dir, "../axe-core")),
);
assert.ok(bin, "Use scripts/accessibility.sh");
const require = createRequire(join(bin, "../test.js"));
const { chromium } = require("playwright");
const axe = require("axe-core");
const base = process.argv[2];
assert.match(base, /^http:\/\/127\.0\.0\.1:\d+$/);
const pages = JSON.parse(readFileSync(0, "utf8"));
const label = "OFFICIAL: Sensitive";
const item = "/v/kv-test/secrets/db-password";
const review = "/v/kv-test/access/review";
const marker = "synthetic-reveal-marker";

// Navigate only by Tab. Never move focus from the driver.
async function tab(page, selector) {
  await page.locator(selector).first().waitFor();
  for (let i = 0; i < 160; i++) {
    if (await page.evaluate((s) => document.activeElement.matches(s), selector)) {
      const visible = await page.evaluate(() => {
        const el = document.activeElement;
        const rect = el.getBoundingClientRect();
        return rect.bottom > 0 && rect.top < innerHeight && rect.left < innerWidth && rect.right > 0;
      });
      assert.ok(visible, "Focus outside viewport " + selector);
      return;
    }
    await page.keyboard.press("Tab");
  }
  assert.fail("Not reached by keyboard " + selector);
}

async function enter(page, selector) {
  await tab(page, selector);
  await page.keyboard.press("Enter");
}

async function edit(page, value) {
  await page.goto(base + item + "/edit");
  await tab(page, "#description");
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type(value);
}

function printCheck(pdf) {
  const text = execFileSync("pdftotext", ["-layout", "-", "-"], { input: pdf, encoding: "utf8" });
  assert.ok(!text.includes(marker), "Revealed value in print");
  const sheets = text.split("\f").filter((s) => s.trim());
  assert.ok(sheets.length);
  for (const sheet of sheets) {
    assert.equal(sheet.split(label).length - 1, 2, "Expected both marks on every printed sheet");
  }
  return sheets.length;
}

async function walk(ctx, worker, zoom, theme) {
  await ctx.clearCookies();
  const page = await ctx.newPage();
  await page.goto(base + "/auth/sign-in?return_to=" + encodeURIComponent(item));
  await worker.evaluate(async (factor) => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    await chrome.tabs.setZoom(tab.id, factor);
    const actual = await chrome.tabs.getZoom(tab.id);
    if (Math.abs(actual - factor) > 0.001) throw Error("Unexpected zoom " + actual);
  }, zoom);
  await page.waitForFunction((z) => Math.abs(innerWidth * z - 1280) < 8, zoom);
  console.log(theme, zoom, "CSS width", await page.evaluate(() => innerWidth));
  await enter(page, ".auth-submit");
  await enter(page, "form button");
  await page.waitForURL(base + item);
  assert.ok(!(await page.content()).includes(marker));
  await tab(page, "details.menu summary");
  await page.keyboard.press("ArrowDown");
  await page.locator(".menu-list :focus").waitFor();
  await page.keyboard.press("Escape");
  await page.locator("details.menu:not([open]) summary:focus").waitFor();
  await enter(page, 'form[action$="/reveal"] button[type=submit]');
  const value = page.locator("[data-secret-value]").first();
  await value.waitFor();
  assert.ok((await value.inputValue()) === marker);
  await page.emulateMedia({ media: "print" });
  assert.equal(await value.isVisible(), false);
  await page.emulateMedia({ media: null });
  if (zoom === 1) printCheck(await page.pdf({ preferCSSPageSize: true }));
  await enter(page, "[data-hide-link]");
  await page.waitForURL(base + item);
  assert.ok(!(await page.content()).includes(marker));

  const theirs = "Other edit " + theme + zoom;
  await edit(page, "My draft");
  const other = await ctx.newPage();
  await edit(other, theirs);
  const save = 'form[action$="/edit"] button[type=submit]';
  await enter(other, save);
  await other.waitForURL(base + item);
  await other.close();
  await page.bringToFront();
  const answer = page.waitForResponse((r) => r.url().endsWith("/edit") && r.request().method() === "POST");
  await enter(page, save);
  assert.equal((await answer).status(), 409);
  const summary = page.locator("[data-error-summary]:focus");
  await summary.waitFor();
  assert.match(await summary.innerText(), /changed since you opened it[\s\S]*My draft/);
  assert.equal(await page.locator("#description").inputValue(), theirs);
  assert.ok((await page.locator("body").ariaSnapshot()).includes("changed since you opened it"));

  await page.goto(base + review);
  assert.ok((await page.locator(".review-items th[scope=col]").count()) >= 8);
  const region = '[aria-labelledby="review-caption"]';
  const table = page.locator(region);
  assert.ok((await table.locator("th[scope=row] a").count()) >= 49);
  if (await table.evaluate((el) => el.scrollWidth > el.clientWidth)) {
    await tab(page, region);
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction((s) => document.querySelector(s).scrollLeft > 0, region);
  }
  await tab(page, region + " th a");
  for (let i = 0; i < 30 && !(await page.locator('a[href*="review.csv"]:focus').count()); i++) {
    await page.keyboard.press("Shift+Tab");
  }
  assert.equal(await page.locator('a[href*="review.csv"]:focus').count(), 1);
  const download = page.waitForEvent("download");
  await enter(page, 'a[href*="review.csv"]');
  const csv = readFileSync(await (await download).path(), "utf8");
  assert.ok(csv.startsWith("Protective marking," + label + "\r\n") && csv.includes("db-password"));
  const sheets = zoom === 1 ? printCheck(await page.pdf({ preferCSSPageSize: true })) : 0;
  if (zoom === 1) assert.ok(sheets > 1);
  console.log(theme, zoom * 100 + "%", "keyboard journeys passed", sheets ? sheets + " review sheets" : "");
  await page.close();
}

async function timeChecks(ctx, theme) {
  const page = await ctx.newPage();
  const [, status] = pages.find(([name]) => name === "populated GET /status");
  await page.route(base + "/time", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: status.replace(/data-remaining="\d+"/, 'data-remaining="60"'),
    }),
  );
  // Local deadlines span both the repeated hour and the skipped hour.
  for (const [at, expected] of [
    ["2027-04-03T15:58:00Z", "2:59"],
    ["2027-04-03T16:00:00Z", "2:01"],
    ["2027-10-02T15:58:00Z", "1:59"],
    ["2027-10-02T16:00:00Z", "3:01"],
  ]) {
    await page.clock.setFixedTime(new Date(at));
    await page.goto(base + "/time");
    const warning = page.locator('.idle-status[role="status"]');
    await warning.getByText(/signed out at/).waitFor();
    assert.ok((await warning.innerText()).includes(expected), at);
    assert.equal(
      await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme),
      theme === "dark" ? "dark" : "normal",
    );
  }
  console.log(theme, "Sydney clock transitions passed");
  await page.close();
}

async function scan(ctx, theme) {
  const page = await ctx.newPage();
  const issues = new Map(),
    incomplete = new Set();
  let body;
  await page.route(base + "/fixture", (route) => route.fulfill({ contentType: "text/html", body }));
  await page.addInitScript({ content: axe.source });
  for (const [name, html] of pages) {
    body = html;
    await page.goto(base + "/fixture");
    const result = await page.evaluate(async () => {
      await document.fonts.ready;
      const marks = [...document.querySelectorAll(".protective-marking")];
      const { violations, incomplete } = await axe.run(document, {
        runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
      });
      return {
        lang: document.documentElement.lang,
        labels: marks.map((el) => el.innerText),
        violations: violations.map((v) => [v.id, v.nodes[0].target.join(" ")]),
        incomplete: incomplete.map((v) => v.id),
      };
    });
    assert.equal(result.lang, "en-AU", name);
    assert.deepEqual(result.labels, [label, label], name);
    for (const [id, target] of result.violations) {
      const key = id + " " + target;
      if (!issues.has(key)) console.error(theme, name, key);
      issues.set(key, (issues.get(key) || 0) + 1);
    }
    for (const id of result.incomplete) incomplete.add(id);
    if (name.includes("executive/export")) printCheck(await page.pdf({ preferCSSPageSize: true }));
  }
  console.log(theme, pages.length, "axe scans. Manual review needed", [...incomplete].join(", "));
  await page.close();
  if (issues.size) process.exitCode = 1;
}

// A test-only extension uses Chrome's actual tab zoom, including reflow.
const dir = mkdtempSync(join(tmpdir(), "keyring-zoom-"));
try {
  writeFileSync(
    join(dir, "manifest.json"),
    JSON.stringify({
      manifest_version: 3,
      name: "Test zoom",
      version: "1",
      background: { service_worker: "worker.js" },
    }),
  );
  writeFileSync(join(dir, "worker.js"), "chrome.runtime.onInstalled.addListener(() => {});");
  for (const theme of ["light", "dark"]) {
    const ctx = await chromium.launchPersistentContext("", {
      channel: "chromium",
      viewport: null,
      locale: "en-AU",
      timezoneId: "Australia/Sydney",
      colorScheme: theme,
      args: ["--window-size=1280,960", "--disable-extensions-except=" + dir, "--load-extension=" + dir],
    });
    try {
      ctx.setDefaultTimeout(7000);
      const worker = ctx.serviceWorkers()[0] || (await ctx.waitForEvent("serviceworker"));
      await timeChecks(ctx, theme);
      for (const zoom of [1, 2, 4]) {
        try {
          await walk(ctx, worker, zoom, theme);
        } catch (error) {
          console.error(
            theme,
            zoom,
            error.message.split("\n")[0],
            error.stack.split("\n").find((l) => l.includes("accessibility.mjs:")),
          );
          process.exitCode = 1;
          for (const page of ctx.pages().slice(1)) await page.close();
        }
      }
      await scan(ctx, theme);
    } finally {
      await ctx.close();
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
