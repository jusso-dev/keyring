// Tests for the non-reveal parts of static/app.js (`copyPlain`, `liveFilter`,
// `idleNotice`, table wrappers, focus, and character counters). The secret
// reveal lifecycle (`reveal` and `say`) is owned and verified by
// `tests/oracles/reveal.oracle.test.ts` (`npm run test:oracles`).
// Run with `node --test tests/js/`. No packages: the browser parts touched
// here are hand-written stubs in stubs.mjs.

import test from "node:test";
import assert from "node:assert/strict";
import { Clock, page, settle } from "./stubs.mjs";

// Let a `say()` land: it empties the region, then fills it 100 ms later.
async function spoken(p) {
  await settle();
  p.clock.advance(150);
  await settle();
}

// The key page's two plain copy buttons, sharing one status line.
function keyPage(opts) {
  return page(
    (h) => [
      h("textarea", { id: "public-pem", value: "PEM TEXT" }),
      h("button", { "data-copy-plain": "public-pem", hidden: true, text: "Copy PEM" }),
      h("textarea", { id: "public-jwk", value: "{}" }),
      h("button", { "data-copy-plain": "public-jwk", hidden: true, text: "Copy JWK" }),
      h("span", { role: "status", "data-copy-plain-status": "" }),
    ],
    opts,
  );
}

test("plain copy says what was copied, and when it failed", async () => {
  const p = keyPage();
  const [pem, jwk] = p.main.querySelectorAll("[data-copy-plain]");
  const status = p.main.querySelector("[data-copy-plain-status]");
  assert.equal(pem.hidden, false);
  pem.click();
  await spoken(p);
  assert.equal(status.textContent, "Copied the PEM.");
  assert.equal(p.clipboard.text, "PEM TEXT");
  jwk.click();
  await spoken(p);
  assert.equal(status.textContent, "Copied the JWK.");
  p.clipboard.refuseWrites = true;
  jwk.click();
  await spoken(p);
  assert.equal(status.textContent, "Couldn't copy the JWK. Select it and copy it yourself.");
});

// Back to a page that came from a post sends the post again, and this one
// reads a secret. Safari also reloads the post, whatever the address says.
test("once a shown value is left, Back goes where Hide does", () => {
  const p = page((h) => [h("a", { href: "/v/kv/secrets/db", "data-hide-link": "", text: "Hide" })]);
  assert.deepEqual(p.replaced, [], "a reload still asks for the value again");
  p.win.dispatch("pagehide");
  assert.deepEqual(p.replaced, ["/v/kv/secrets/db"]);
});

// A list page as templates/secrets/list.html renders it.
function listPage(names, { paged = false } = {}) {
  return page((h) => [
    h("form", { "data-live-filter": "t" }, [h("input", { type: "search" })]),
    h("div", { class: "table-wrap" }, [
      h("table", { id: "t" }, [
        h("caption", { text: "Secrets in kv-test" }),
        h("tbody", {}, names.map((n) => h("tr", { "data-filter-text": n }))),
      ]),
    ]),
    h("p", { "data-live-filter-empty": "", role: "status", hidden: true, text: "No secrets on this page match." }),
    ...(paged ? [h("nav", { class: "pager" })] : []),
  ]);
}

function type(p, text) {
  const input = p.main.querySelector('input[type="search"]');
  input.value = text;
  input.dispatch("input");
}

test("the live filter hides rows at once and speaks the count after a pause", () => {
  const p = listPage(["db-password", "db-user", "api-key"]);
  const count = p.main.querySelector(".visually-hidden");
  const rows = p.main.querySelectorAll("tr");
  type(p, "d");
  type(p, "db");
  assert.deepEqual(rows.map((r) => r.hidden), [false, false, true]);
  assert.equal(count.textContent, "");
  p.clock.advance(300);
  assert.equal(count.textContent, "2 of 3 secrets on this page match.");
  assert.deepEqual(count.texts, ["2 of 3 secrets on this page match."], "spoken once");
});

test("the live filter matches as the server does: any case, no spaces around", () => {
  const p = listPage(["db-password\nenv=prod", "api-key\nenv=dev"]);
  const rows = p.main.querySelectorAll("tr");
  type(p, "  ENV=Prod ");
  assert.deepEqual(rows.map((r) => r.hidden), [false, true]);
  type(p, "   ");
  assert.deepEqual(rows.map((r) => r.hidden), [false, false], "nothing typed hides nothing");
});

test("the live filter points at the server search when there are more pages", () => {
  const p = listPage(["db-password", "api-key"], { paged: true });
  type(p, "api");
  p.clock.advance(300);
  assert.equal(
    p.main.querySelector(".visually-hidden").textContent,
    "1 of 2 secrets on this page matches. Choose Apply to search every page.",
  );
});

test("at zero only the visible message speaks", () => {
  const p = listPage(["db-password"]);
  const count = p.main.querySelector(".visually-hidden");
  const empty = p.main.querySelector("[data-live-filter-empty]");
  assert.equal(empty.textContent, "", "blank until needed");
  type(p, "zzz");
  assert.equal(empty.hidden, false);
  p.clock.advance(300);
  assert.equal(count.textContent, "");
  assert.equal(empty.textContent, "No secrets on this page match.");
  type(p, "");
  p.clock.advance(300);
  assert.equal(empty.hidden, true);
  assert.equal(empty.textContent, "");
});

// The idle notice.
function idle(opts = {}) {
  const { session = "s1", ...rest } = opts;
  return page(() => [], { body: { "data-idle-seconds": "3600", "data-session": session }, ...rest });
}
const notice = (p) => p.main.querySelector(".idle-notice");
const stay = (p) => notice(p).querySelector("button");

test("no idle notice without the attribute, or with it empty", () => {
  assert.equal(page(() => []).main.querySelector(".idle-status"), null);
  assert.equal(page(() => [], { body: { "data-idle-seconds": "" } }).main.querySelector(".idle-status"), null);
});

test("the idle notice appears five minutes before the limit", async () => {
  const p = idle();
  const region = p.main.querySelector(".idle-status");
  assert.equal(region.getAttribute("role"), "status");
  assert.equal(notice(p).hidden, true);
  p.clock.advance(54 * 60_000);
  assert.equal(notice(p).hidden, true);
  p.clock.advance(60_000 + 15_000);
  await spoken(p);
  assert.equal(notice(p).hidden, false);
  assert.equal(stay(p).hidden, false);
  assert.equal(stay(p).textContent, "Stay signed in");
  assert.match(notice(p).querySelector("p").textContent, /signed out in about 5 minutes/);
});

test("Stay signed in calls keepalive and resets the timer", async () => {
  const p = idle();
  p.clock.advance(57 * 60_000);
  stay(p).click();
  await settle();
  assert.equal(p.fetches.length, 1);
  assert.equal(p.fetches[0].url, "/auth/keepalive");
  assert.equal(p.fetches[0].opts.credentials, "same-origin");
  assert.equal(notice(p).hidden, true);
  assert.equal(p.doc.activeElement.textContent, "You're still signed in.");
  // A full hour from the keepalive, not from page load.
  p.clock.advance(54 * 60_000);
  assert.equal(notice(p).hidden, true);
  p.clock.advance(2 * 60_000);
  assert.equal(notice(p).hidden, false);
});

test("key presses do not reset the idle timer", () => {
  const p = idle();
  p.clock.advance(56 * 60_000);
  p.doc.dispatch("keydown");
  p.body.dispatch("keydown");
  p.clock.advance(15_000);
  assert.equal(notice(p).hidden, false);
});

// The server renewed the session, and no page was loaded to say so.
test("a download keeps the page from saying the session ended", () => {
  // What `closest` finds for the script's selector, on a link and in the text.
  const link = (href) => ({
    closest(s) {
      assert.equal(s, "a[href^='/']:not([href*='#'])");
      return href.startsWith("/") && !href.includes("#") ? {} : null;
    },
  });
  const cases = [
    [link("/expiry.csv"), true],
    [link("#main"), false],
    [link("/v/kv-test/secrets/a#versions-heading"), false],
    [link("mailto:kim@example.com"), false],
    [link("https://portal.azure.com/"), false],
    [{}, false],
  ];
  for (const [target, kept] of cases) {
    const p = idle();
    p.clock.advance(50 * 60_000);
    p.doc.dispatch("click", { target });
    p.clock.advance(15 * 60_000);
    assert.equal(notice(p).hidden, kept);
  }
  const p = idle();
  p.clock.advance(50 * 60_000);
  p.doc.dispatch("submit", { target: {} });
  p.clock.advance(15 * 60_000);
  assert.equal(notice(p).hidden, true, "a form that answers with a file");
});

test("being signed out clears the pinned names", async () => {
  const removed = [];
  const storage = { getItem: () => null, setItem() {}, removeItem: (k) => k === "keyring.pins" && removed.push(k) };
  const p = idle({ storage, script: ["pins.js", "app.js"] });
  p.clock.advance(59 * 60_000);
  assert.deepEqual(removed, []);
  p.clock.advance(2 * 60_000);
  assert.deepEqual(removed, ["keyring.pins"]);
});

test("when the limit passes the notice says the person is signed out", async () => {
  const p = idle();
  p.clock.advance(61 * 60_000);
  await spoken(p);
  assert.equal(notice(p).hidden, false);
  assert.equal(stay(p).hidden, true);
  assert.match(notice(p).querySelector("p").textContent, /You have been signed out/);
});

test("a background tab that comes back late shows the signed out message", async () => {
  const p = idle();
  p.clock.skip(2 * 60 * 60_000);
  p.doc.dispatch("visibilitychange");
  await spoken(p);
  assert.equal(stay(p).hidden, true);
  assert.match(notice(p).querySelector("p").textContent, /You have been signed out/);
});

test("a keepalive that finds the session gone says so", async () => {
  const p = idle({ fetch: () => Promise.resolve({ status: 200, redirected: true }) });
  p.clock.advance(57 * 60_000);
  stay(p).click();
  await spoken(p);
  assert.equal(stay(p).hidden, true);
  assert.match(notice(p).querySelector("p").textContent, /You have been signed out/);
});

test("focus on Stay signed in moves to the message when the button goes", async () => {
  const p = idle({ fetch: () => Promise.resolve({ status: 200, redirected: true }) });
  p.clock.advance(57 * 60_000);
  stay(p).focus();
  stay(p).click();
  await spoken(p);
  assert.equal(p.doc.activeElement, notice(p).querySelector("p"));
});

test("a session used in another tab isn't called signed out", async () => {
  const clock = new Clock();
  const tabs = [];
  const a = idle({ clock, tabs });
  clock.advance(56 * 60_000);
  assert.equal(notice(a).hidden, false, "warned");
  const b = idle({ clock, tabs });
  assert.equal(notice(a).hidden, true, "a page loaded in another tab");
  clock.advance(56 * 60_000);
  assert.equal(notice(a).hidden, false);
  assert.equal(notice(b).hidden, false);
  stay(b).click();
  await settle();
  assert.equal(notice(a).hidden, true, "Stay signed in, in another tab");
  clock.advance(61 * 60_000);
  assert.equal(stay(a).hidden, true, "nothing in any tab for an hour");
  assert.equal(stay(b).hidden, true);
});

test("a tab told late counts from when the session was used", () => {
  const clock = new Clock();
  const tabs = [];
  const a = idle({ clock, tabs });
  tabs[0].asleep = true;
  clock.advance(30 * 60_000);
  idle({ clock, tabs });
  clock.advance(40 * 60_000);
  assert.equal(stay(a).hidden, true, "it hasn't heard");
  tabs[0].wake();
  assert.equal(notice(a).hidden, true, "20 minutes left");
  clock.advance(16 * 60_000);
  assert.equal(notice(a).hidden, false);
  assert.equal(stay(a).hidden, false, "warned, not signed out");
});

// Signing in again in another tab starts another session, and this page's form
// token belongs to the one that ended.
test("a tab that was signed out stays so when another tab signs in", async () => {
  const clock = new Clock();
  const tabs = [];
  const a = idle({ clock, tabs });
  clock.advance(61 * 60_000);
  assert.equal(stay(a).hidden, true, "signed out");
  idle({ clock, tabs, session: "s2" });
  await spoken(a);
  assert.equal(notice(a).hidden, false);
  assert.match(notice(a).querySelector("p").textContent, /You have been signed out/);
  // A page of the same session means that it hadn't ended: a download had
  // kept it going, which no tab hears of.
  idle({ clock, tabs });
  assert.equal(notice(a).hidden, true);
});

test("a keepalive that can't reach Keyring can be tried again", async () => {
  const p = idle({ fetch: () => Promise.reject(new Error("offline")) });
  p.clock.advance(57 * 60_000);
  stay(p).click();
  await spoken(p);
  assert.equal(stay(p).hidden, false);
  assert.match(notice(p).querySelector("p").textContent, /Couldn't reach Keyring/);
});

// Table wrappers as the _ui.html table_wrap macro renders them (static/behaviors.js).
function tables(widths) {
  return page((h) =>
    widths.map(([scrollWidth, clientWidth]) =>
      h("div", { class: "table-wrap", role: "region", tabindex: "0", "data-table-wrap": "", scrollWidth, clientWidth }),
    ),
    { script: "behaviors.js" },
  );
}

test("a table wrapper is a tab stop only while its table overflows", () => {
  const p = tables([[900, 400], [300, 400]]);
  const [wide, narrow] = p.main.querySelectorAll("[data-table-wrap]");
  assert.equal(wide.getAttribute("tabindex"), "0");
  assert.equal(narrow.hasAttribute("tabindex"), false);
});

test("a table's edge is marked while there is more past it", () => {
  const p = tables([[900, 400], [300, 400]]);
  const [wide, narrow] = p.main.querySelectorAll("[data-table-wrap]");
  assert.equal(wide.hasAttribute("data-more"), true);
  assert.equal(narrow.hasAttribute("data-more"), false);
  wide.scrollLeft = 200;
  wide.dispatch("scroll");
  assert.equal(wide.hasAttribute("data-more"), true);
  wide.scrollLeft = 499.5;
  wide.dispatch("scroll");
  assert.equal(wide.hasAttribute("data-more"), false, "at the end, give or take a rounded pixel");
  wide.scrollLeft = 0;
  wide.dispatch("scroll");
  assert.equal(wide.hasAttribute("data-more"), true);
});

test("the tab stop follows the table when the window is resized", () => {
  const p = tables([[300, 400]]);
  const wrap = p.main.querySelector("[data-table-wrap]");
  assert.equal(wrap.hasAttribute("tabindex"), false);
  wrap.clientWidth = 200;
  p.win.dispatch("resize");
  assert.equal(wrap.hasAttribute("tabindex"), false, "waits for resizing to stop");
  p.clock.advance(200);
  assert.equal(wrap.getAttribute("tabindex"), "0");
  wrap.clientWidth = 600;
  p.win.dispatch("resize");
  p.clock.advance(200);
  assert.equal(wrap.hasAttribute("tabindex"), false);
});

test("a flash message takes focus when there is no error summary", () => {
  const p = page((h) => [h("p", { tabindex: "-1", "data-flash": "", text: "Saved." })]);
  assert.equal(p.doc.activeElement, p.main.querySelector("[data-flash]"));
});

test("an error summary takes focus before a flash message", () => {
  const p = page((h) => [
    h("p", { tabindex: "-1", "data-flash": "", text: "Saved." }),
    h("div", { tabindex: "-1", "data-error-summary": "" }),
  ]);
  assert.equal(p.doc.activeElement, p.main.querySelector("[data-error-summary]"));
});

// The description counter (templates/_ui.html, description_field).
test("the counter says how many characters are left, and isn't a live region", () => {
  const p = page((h) => [
    h("textarea", { id: "description", maxlength: "256", value: "abc" }),
    h("p", { id: "description-count", "data-count-for": "description", text: "Up to 256 characters." }),
  ]);
  const box = p.main.querySelector("textarea");
  const line = p.main.querySelector("[data-count-for]");
  assert.equal(line.textContent, "253 of 256 characters left.");
  assert.equal(line.getAttribute("role"), null);
  box.value = "😀" + "a".repeat(10);
  box.dispatch("input");
  assert.equal(line.textContent, "244 of 256 characters left.", "counted as the server counts");
});

test("the counter leaves a line alone when its field is missing", () => {
  const p = page((h) => [h("p", { "data-count-for": "nothing", text: "Up to 256 characters." })]);
  assert.equal(p.main.querySelector("[data-count-for]").textContent, "Up to 256 characters.");
});
