// Tries what the page scripts do in real browser engines, on the demo in
// tests/screenshots.rs. scripts/browsers.sh runs it and says how. The tests in
// tests/js use stand-ins for the browser, and engines differ in ways those
// can't show: Safari sends a form again on Back, and doesn't focus a button
// that is clicked. Nothing is saved, though values of the demo are shown.

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join } from "node:path";

// As in scripts/screenshots.mjs.
function loadPlaywright() {
  for (const dir of (process.env.PATH || "").split(":")) {
    if (dir.endsWith(join("node_modules", ".bin")) && existsSync(join(dir, "..", "playwright", "package.json"))) {
      return createRequire(join(dir, "..", "noop.js"))("playwright");
    }
  }
  throw new Error("Playwright not found. Run this through scripts/browsers.sh.");
}

const playwright = loadPlaywright();
const base = `http://127.0.0.1:${process.env.KEYRING_DEMO_PORT || "3999"}`;
const [cookieName, cookieValue] = (process.env.KEYRING_DEMO_COOKIE || "").split("=");
if (!cookieName || !cookieValue) {
  throw new Error("Set KEYRING_DEMO_COOKIE to the line the demo prints, such as keyring_session=abc.");
}
const vault = "/v/kv-payments-prod";
const secret = `${vault}/secrets/stripe-webhook-secret`;

const show = async (page) => {
  await page.goto(base + secret);
  await page.locator('form[action$="/reveal"] button[type=submit]').click();
  await page.waitForSelector("[data-reveal]");
  const value = await page.locator("[data-secret-value]").first().inputValue();
  assert.ok(value.length > 5, "the value is shown");
  return value;
};
// What a person could read on the page, a value in a field included.
const readable = (page) =>
  page.evaluate(() => document.body.innerText + [...document.querySelectorAll("input, textarea")].map((e) => e.value).join(" "));
const focused = (page) => page.evaluate(() => document.activeElement.textContent.trim() || document.activeElement.id);

const checks = {
  async "report timestamps line up with the page description and help"(page) {
    await page.setViewportSize({ width: 1440, height: 900 });
    for (const path of [`${vault}/access/review`, "/environments?group=payments"]) {
      await page.goto(base + path);
      const head = page.locator(".page-head");
      const parts = [head.locator(".page-desc"), head.getByText(/^Page generated /), head.locator("details.about summary")];
      const centres = await Promise.all(
        parts.map((part) => part.evaluate(async (element) => {
          await document.fonts.ready;
          const box = element.getBoundingClientRect();
          return box.top + box.height / 2;
        })),
      );
      assert.ok(Math.max(...centres) - Math.min(...centres) <= 1, `${path}: row centres ${centres}`);
    }
  },

  async "filters and form errors keep keyboard focus without scripts"(page) {
    const context = await page.context().browser().newContext({
      javaScriptEnabled: false,
      storageState: await page.context().storageState(),
      viewport: { width: 375, height: 667 },
    });
    try {
      const tab = await context.newPage();
      tab.setDefaultTimeout(5000);
      await tab.goto(`${base}${vault}/secrets?tag=owner&older=1`);
      const toggle = tab.locator(".filter-more summary");
      await toggle.press("Enter");
      await tab.locator("#older").fill("7d");
      await toggle.press("Enter");
      await tab.getByRole("button", { name: "Apply", exact: true }).press("Enter");
      await tab.locator("#older:focus").waitFor();
      assert.ok(await tab.locator("#older-error").isVisible());
      await tab.locator("#older").fill(" 2 ");
      await tab.locator("#older").press("Enter");
      await tab.getByRole("link", { name: /Remove filter Tag/ }).press("Enter");
      await tab.locator(".filter-more summary:focus").waitFor();
      assert.match(await tab.locator(".filter-chips").innerText(), /2 days/);

      await tab.goto(`${base}${vault}/secrets/-/new`);
      await tab.locator("#name").fill("bad name");
      await tab.getByRole("button", { name: "Create secret" }).press("Enter");
      await tab.locator("[data-error-summary]:focus").waitFor();
      assert.ok(await tab.locator('[aria-invalid="true"]').count() >= 2);
    } finally {
      await context.close();
    }
  },

  async "a list is filtered as you type"(page) {
    await page.goto(`${base}${vault}/secrets`);
    const rows = page.locator("tbody tr:visible");
    const all = await rows.count();
    await page.locator("form[data-live-filter] input[type=search]").pressSequentially("stripe");
    assert.ok((await rows.count()) > 0 && (await rows.count()) < all);
  },

  async "a value is shown, copied, and gone with Hide"(page) {
    const value = await show(page);
    await page.locator("[data-copy]").first().click();
    await page.waitForFunction(() => /^Copied/.test(document.querySelector("[data-copy-status]").textContent));
    await page.locator("[data-hide-link]").click();
    await page.waitForSelector("[data-reveal]", { state: "detached" });
    assert.ok(!(await readable(page)).includes(value));
  },

  // Chromium clears it by itself, and the others once the page is clicked.
  async "a copied value is off the clipboard when its time is up"(page) {
    await page.clock.install();
    const value = await show(page);
    await page.locator("[data-copy]").first().click();
    const status = () => page.locator("[data-copy-status]").textContent();
    const says = (words) => page.waitForFunction((w) => document.querySelector("[data-copy-status]").textContent.includes(w), words);
    await says("Copied");
    await new Promise((done) => setTimeout(done, 6000)); // A click counts for some seconds.
    await page.clock.fastForward(31_000);
    await says("Value hidden.");
    if (!(await status()).includes("Clipboard cleared")) {
      assert.match(await status(), /click on it, or clear it yourself/);
      await page.locator("h1").click();
    }
    await says("Clipboard cleared");
    await page.goto(`${base}/search`);
    const box = page.locator("main input[name=q]");
    await box.click();
    await page.keyboard.press("ControlOrMeta+V");
    assert.ok(!(await box.inputValue()).includes(value), "still on the clipboard");
  },

  async "Back never shows a value again"(page) {
    const posts = [];
    page.on("request", (r) => r.method() === "POST" && posts.push(r.url()));
    const ways = {
      Hide: () => page.locator("[data-hide-link]").click(),
      "a link": () => page.locator(`nav a[href="${vault}/keys"]`).first().click(),
      "an address": () => page.goto(`${base}/vaults`),
    };
    for (const [way, leave] of Object.entries(ways)) {
      const value = await show(page);
      posts.length = 0;
      await leave();
      await page.waitForSelector("[data-reveal]", { state: "detached" });
      await page.waitForLoadState();
      // Firefox can lose the change to its history that a page makes as it is
      // left, and then says that the document has expired.
      const expired = await page.goBack().then(() => false, (e) => /NOT_CACHED/.test(e.message) || Promise.reject(e));
      if (!expired) assert.equal(new URL(page.url()).pathname, secret, `left by ${way}`);
      assert.ok(!(await readable(page)).includes(value), `left by ${way}`);
      assert.deepEqual(posts, [], `left by ${way}: no form is sent again`);
    }
  },

  async "the keyboard pins a secret, and Home has it"(page) {
    await page.goto(base + secret);
    const pin = page.locator("button[aria-pressed]");
    await pin.focus();
    await page.keyboard.press("Space");
    assert.equal(await pin.getAttribute("aria-pressed"), "true");
    await page.goto(`${base}/`);
    assert.ok((await page.locator("main").innerText()).includes("stripe-webhook-secret"));
  },

  async "focus follows the tag rows"(page) {
    await page.goto(`${base}${vault}/secrets/-/new`);
    const names = page.locator("input[data-tag-name]");
    const before = await names.count();
    await page.getByRole("button", { name: "Add a tag" }).click();
    assert.equal(await names.count(), before + 1);
    assert.equal(await focused(page), await names.last().getAttribute("id"));
    await page.getByRole("button", { name: /^Remove tag/ }).last().click();
    assert.match(await focused(page), /^(Remove|Add a tag)/);
  },

  async "the generator fills the form it came from"(page) {
    await page.goto(`${base}${vault}/secrets/-/new`);
    const [generator] = await Promise.all([
      page.context().waitForEvent("page"),
      page.locator('a[href*="/generator"][target]').first().click(),
    ]);
    await generator.locator('main form button[type="submit"]').first().click();
    // It closes its own tab, which can be before the click is done.
    await generator.locator("[data-use-value]").click().catch((e) => /closed/.test(e.message) || Promise.reject(e));
    await page.waitForFunction(() => document.getElementById("value").value.length > 8);
  },

  // Entra is another site, and the browser holds the cookies to their rules
  // on the way there and back.
  async "signing in and out, and a form sent after signing out elsewhere"(page) {
    const context = page.context();
    const signIn = async (tab) => {
      await tab.getByRole("link", { name: "Sign in with Microsoft" }).click();
      await tab.getByRole("button", { name: "alex@example.com" }).click();
    };
    await context.clearCookies();
    await page.goto(base + secret);
    await signIn(page);
    await page.waitForURL(base + secret);
    const form = await context.newPage();
    form.setDefaultTimeout(10_000);
    await form.goto(`${base}${secret}/edit`);
    // Start editing while signed in. Typing after sign-out would itself
    // tell this tab the session had ended, before the form could be sent.
    await form.locator("#owner").fill("nobody@example.com");
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.waitForURL(`${base}/auth/signed-out`);
    await page.goBack().catch((e) => /NOT_CACHED/.test(e.message) || Promise.reject(e));
    assert.ok(!(await readable(page)).includes("Show value"), "Back after signing out shows no secret's page");
    await form.getByRole("button", { name: "Save changes" }).click();
    await form.getByText("You were signed out before that was saved").waitFor();
    await signIn(form);
    await form.waitForURL(`${base}${secret}/edit`);
    await form.getByText("You were signed out before that was saved. Nothing changed.").waitFor();
    assert.notEqual(await form.locator("#owner").inputValue(), "nobody@example.com");
  },

  async "locking ends a session in every tab and asks for a fresh sign-in"(page) {
    const context = page.context();
    // Use a session of our own. Other checks still need the demo session.
    await context.clearCookies();
    await page.goto(base + "/status");
    await page.getByRole("link", { name: "Sign in with Microsoft" }).click();
    await page.getByRole("button", { name: "alex@example.com" }).click();
    await page.waitForURL(base + "/status");
    const other = await context.newPage();
    await other.goto(base + secret);
    await page.getByRole("button", { name: "Lock", exact: true }).click();
    await page.getByText("Keyring is locked.", { exact: false }).waitFor();
    await other.waitForURL(base + "/auth/signed-out", { timeout: 10000 });
    await page.getByRole("link", { name: "Sign in with Microsoft" }).click();
    await page.getByRole("button", { name: "alex@example.com" }).waitFor();
    assert.equal(new URL(page.url()).searchParams.get("prompt"), "login");
  },

  async "somebody idle is warned, can stay, and is told when they are signed out"(page) {
    await page.clock.install();
    await page.goto(`${base}${vault}/secrets`);
    const limit = Number(await page.evaluate(() => document.body.getAttribute("data-idle-seconds")));
    const notice = page.locator(".idle-notice");
    assert.ok(!(await notice.isVisible()));
    await page.clock.fastForward((limit - 120) * 1000);
    // From the keyboard: a click leaves focus where it was in Safari and in
    // Firefox on a Mac, and the notice leaves it there too.
    await notice.getByRole("button", { name: "Stay signed in" }).press("Enter");
    await notice.waitFor({ state: "hidden" });
    // Said a moment later, so that it is announced.
    await page.getByText("You're still signed in.").waitFor({ state: "attached" });
    assert.equal(await focused(page), "You're still signed in.");
    await page.clock.fastForward((limit + 1) * 1000);
    await page.waitForURL("**/auth/sign-in?reason=expired");
    await page.getByText("Your session has ended. Sign in again to carry on.").waitFor();
    assert.equal(await page.locator(".account").count(), 0);
  },

  // Only on a demo that can share: KEYRING_SHARING=true.
  async "somebody to share with is picked by keyboard and by mouse"(page) {
    await page.goto(base + secret);
    const share = page.getByRole("link", { name: "Share", exact: true });
    if (!(await share.count())) return "sharing is off";
    await share.click();
    const [who, id, list] = ["input[data-share-query]", "input[data-share-principal]", "[data-share-results]"].map((s) => page.locator(s));
    const picked = (name) => page.locator("[data-share-status]").getByText(`Picked ${name}`).waitFor();
    await who.pressSequentially("jo");
    await list.getByRole("option").nth(1).waitFor();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    const second = (await list.locator('[aria-selected="true"]').innerText()).split(" (")[0];
    await page.keyboard.press("Enter");
    await picked(second);
    assert.ok((await id.inputValue()).length === 36 && !(await list.isVisible()));
    await who.press("Backspace");
    assert.equal(await id.inputValue(), "", "an edited name is nobody yet");
    await who.fill("payments");
    await list.getByRole("option").first().click();
    await picked("Payments on call");
    assert.equal(await who.evaluate((e) => document.activeElement === e), true);
    await who.fill("jordan");
    await list.getByRole("option").first().waitFor();
    await page.keyboard.press("Escape");
    assert.ok(!(await list.isVisible()));
    assert.equal(await id.inputValue(), "");
  },

  // A checkbox says `input` before `change`, which stubs forget.
  async "one box ticks every row that shows"(page) {
    await page.goto(`${base}${vault}/secrets`);
    const [all, rows] = [page.locator("thead input[type=checkbox]"), page.locator("tbody input[name=item]")];
    const ticked = () => page.locator("tbody input[name=item]:checked").count();
    await page.locator("form[data-live-filter] input[type=search]").fill("payments");
    await all.check();
    const some = await ticked();
    assert.ok(some > 1 && some < (await rows.count()), "only those that show");
    await page.locator("form[data-live-filter] input[type=search]").fill("");
    assert.equal(await all.evaluate((e) => e.indeterminate), true);
    await all.check();
    assert.equal(await ticked(), await rows.count());
    await page.locator("details.bulk > summary").getByText(`(${await rows.count()} ticked)`).waitFor();
    await all.uncheck();
    assert.equal(await ticked(), 0);
  },

  // Shown by the stylesheet alone, from the option that is chosen.
  async "a bulk change shows only the fields it has"(page) {
    await page.goto(`${base}${vault}/secrets`);
    await page.locator("details.bulk > summary").click();
    const fields = page.locator("#bulk-form :is(input, select):not([type=hidden]):visible");
    const shown = () => fields.evaluateAll((all) => all.map((e) => e.name));
    for (const [op, names] of Object.entries({
      tag_set: ["op", "tag_name", "tag_value"],
      tag_remove: ["op", "tag_name"],
      owner_set: ["op", "owner"],
      expiry: ["op", "expires"],
      disable: ["op"],
      description_set: ["op", "description"],
    })) {
      await page.locator("#bulk-op").selectOption(op);
      assert.deepEqual(await shown(), names, op);
    }
  },

  async "Escape closes a menu and goes back to its button"(page) {
    await page.goto(base + secret);
    const more = page.locator('details[data-behavior="menu"] > summary').first();
    await more.click();
    await page.keyboard.press("Escape");
    assert.deepEqual(await more.evaluate((e) => [e.parentElement.open, document.activeElement === e]), [false, true]);
  },

  // Each kind of page once, at a phone's width and a desktop's.
  async "no page has script errors, blocked files or sideways scrolling"(page) {
    const wrong = [];
    // Chrome's advice on a header that Keyring has no use for.
    const advice = /cross-origin isolated/;
    page.on("console", (m) => /error|warning/.test(m.type()) && !advice.test(m.text()) && wrong.push(`${page.url()}: ${m.text()}`));
    page.on("pageerror", (e) => wrong.push(`${page.url()}: ${e.message}`));
    page.on("response", (r) => r.url().includes("/static/") && r.status() >= 400 && wrong.push(`${r.url()}: ${r.status()}`));
    const kind = (path) => path.replace(/=[^&]*/g, "").replace(/^\/v\/[^/?]+/, "/v").replace(/\/(secrets|certificates|keys)\/(?!-)[^/?]+/, "/$1/:name");
    const seen = new Set();
    const next = ["/", `${vault}/secrets`, `${vault}/certificates`, `${vault}/keys`];
    while (next.length && seen.size < 120) {
      const path = next.shift();
      if (seen.has(kind(path))) continue;
      seen.add(kind(path));
      // A certificate's public part, or a CSV file, isn't a page.
      const answer = await page.goto(base + path).catch((e) => {
        if (!/Download is starting|ERR_ABORTED/.test(e.message)) throw e;
      });
      if (!answer) continue;
      if (answer.status() >= 500) wrong.push(`${path}: ${answer.status()}`);
      for (const width of [390, 1280]) {
        await page.setViewportSize({ width, height: 850 });
        const [over, short] = await page.evaluate(() => [
          document.documentElement.scrollWidth - document.documentElement.clientWidth,
          [...document.querySelectorAll("main :is(select, button, input:not([type=checkbox], [type=radio], [type=hidden]))")]
            .filter((e) => e.offsetParent && e.offsetHeight < 24)
            .map((e) => e.id || e.textContent.trim()),
        ]);
        if (over > 0) wrong.push(`${path}: ${over}px too wide at ${width}`);
        if (short.length) wrong.push(`${path}: under 24px tall at ${width}: ${short}`);
      }
      const links = await page.$$eval("a[href]", (all) => all.map((a) => a.getAttribute("href")));
      next.push(...links.filter((l) => l.startsWith("/") && !l.startsWith("/auth/")));
    }
    assert.ok(seen.size > 50, `${seen.size} kinds of page`);
    assert.deepEqual([...new Set(wrong)], []);
  },
};

// Dedicated demo with a one-minute idle limit and authentication context c1.
// These checks use their own logins, never the demo's original session.
const sessionChecks = {
  async "a real step-up in another tab leaves the draft in place"(page) {
    const context = page.context();
    await context.clearCookies();
    await page.goto(base + secret);
    await page.getByRole("link", { name: "Sign in with Microsoft" }).click();
    await page.getByRole("button", { name: "alex@example.com" }).click();
    await page.waitForURL(base + secret);
    const form = await context.newPage();
    await form.goto(base + secret + "/edit");
    await form.locator("#owner").fill("draft@example.co");
    await page.locator('form[action$="/reveal"] button[type=submit]').click();
    await page.locator('a[href*="reason=step_up"]').first().click();
    await page.getByRole("button", { name: "alex@example.com" }).click();
    await page.waitForURL(base + secret);
    await page.locator('form[action$="/reveal"] button[type=submit]').click();
    await page.waitForSelector("[data-reveal]");
    await form.bringToFront();
    await form.locator("#owner").press("End");
    await form.locator("#owner").press("m");
    await form.getByText(/renewed.*Reload.*saving/).waitFor({ timeout: 10000 });
    assert.equal(await form.locator("#owner").inputValue(), "draft@example.com");
    if (process.env.KEYRING_SHOTS === "guides") {
      await form.screenshot({ path: "docs/images/guides/01-renewed.png", caret: "hide" });
    }
  },

  async "following links alone keeps the session alive past a minute"(page) {
    await page.context().clearCookies();
    await page.goto(base + "/status");
    await page.getByRole("link", { name: "Sign in with Microsoft" }).click();
    await page.getByRole("button", { name: "alex@example.com" }).click();
    await page.waitForURL(base + "/status");
    assert.equal(await page.locator("body").getAttribute("data-idle-seconds"), "60");
    for (let i = 0; i < 4; i++) {
      await page.waitForTimeout(16000);
      const path = i % 2 ? "/status" : "/vaults";
      const request = page.waitForRequest(r => r.isNavigationRequest() && r.url() === base + path);
      await page.locator('a[href="' + path + '"]').first().click();
      const activation = await (await request).headerValue("sec-fetch-user");
      console.log("Sec-Fetch-User", activation || "absent");
      await page.waitForURL(base + path);
      assert.equal(await page.locator(".account").count(), 1);
    }
  },
};

async function tryAll(engine) {
  const browser = await playwright[engine].launch();
  let failed = 0;
  for (const [name, check] of Object.entries(process.env.KEYRING_DEMO_SESSIONS ? sessionChecks : checks)) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 850 } });
    await context.addCookies([{ name: cookieName, value: cookieValue, url: base }]);
    if (engine === "chromium") await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: base });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    try {
      const not = await check(page);
      console.log(`${not ? "not run" : "ok     "} ${engine}: ${name}${not ? `, as ${not}` : ""}`);
    } catch (e) {
      failed += 1;
      console.log(`FAILED  ${engine}: ${name}\n${e.message.split("\n").slice(0, 12).join("\n")}`);
    }
    await context.close();
  }
  await browser.close();
  return failed;
}

const engines = (process.env.KEYRING_BROWSERS || "chromium webkit firefox").split(/[\s,]+/).filter(Boolean);
const failed = await Promise.all(
  engines.map((engine) =>
    tryAll(engine).catch((e) => {
      console.log(`FAILED  ${engine}: it didn't start\n${e.message.split("\n")[0]}`);
      return 1;
    }),
  ),
);
process.exit(failed.some((n) => n > 0) ? 1 : 0);
