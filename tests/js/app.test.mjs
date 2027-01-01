// Tests for the non-reveal parts of static/app.js (`copyPlain`,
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
// It keeps the place that Forward goes to from before the page is left, too:
// by then it must be a page to ask for and not one to post.
test("once a shown value is left, Back and Forward go where Hide does", () => {
  const p = page((h) => [h("a", { href: "/v/kv/secrets/db", "data-hide-link": "", text: "Hide" })]);
  assert.deepEqual(p.replaced, [], "a reload still asks for the value again");
  p.win.dispatch("beforeunload");
  assert.deepEqual(p.replaced, [p.win.location.href], "a reload still shows the value");
  p.win.dispatch("pagehide");
  assert.deepEqual(p.replaced, [p.win.location.href, "/v/kv/secrets/db"]);
});

// The idle notice.
function idle(opts = {}) {
  const { session = "s1", ...rest } = opts;
  return page(() => [], { body: { "data-idle-seconds": "3600", "data-activity": "page-proof", "data-session": session }, ...rest });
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
  // When, and not how long is left: nothing says it again as time goes by.
  const at = new Date(1_000_000 + 60 * 60_000).toISOString().slice(11, 16);
  const said = notice(p).querySelector("p").textContent;
  assert.ok(said.startsWith(`You will be signed out at ${at} because`), said);
});

test("Stay signed in calls keepalive and resets the timer", async () => {
  const p = idle();
  p.clock.advance(57 * 60_000);
  stay(p).click();
  await settle();
  assert.equal(p.fetches.length, 1);
  assert.equal(p.fetches[0].url, "/auth/keepalive");
  assert.equal(p.fetches[0].opts.credentials, "same-origin");
  assert.equal(p.fetches[0].opts.headers["X-Keyring-Activity"], "page-proof");
  assert.equal(notice(p).hidden, true);
  await spoken(p);
  const done = p.main.children[1];
  assert.equal(done.getAttribute("role"), "status");
  assert.equal(done.textContent, "You're still signed in.");
  // A full hour from the keepalive, not from page load.
  p.clock.advance(54 * 60_000);
  assert.equal(notice(p).hidden, true);
  p.clock.advance(2 * 60_000);
  assert.equal(notice(p).hidden, false);
});

// Somebody half way down a long form.
test("Stay signed in gives focus back to where it was, without scrolling", async () => {
  const p = page((h) => [h("input", { name: "notes" })], { body: { "data-idle-seconds": "3600", "data-activity": "page-proof", "data-session": "s1" } });
  const field = p.main.querySelector("input");
  field.focus();
  p.clock.advance(57 * 60_000);
  stay(p).focus();
  stay(p).click();
  await settle();
  assert.equal(p.doc.activeElement, field);
  assert.equal(p.doc.focused.at(-1).preventScroll, true);
  // The same when another tab closes the notice.
  p.clock.advance(57 * 60_000);
  stay(p).focus();
  stay(p).click();
  await settle();
  assert.equal(p.doc.activeElement, field);
  // Focus that is elsewhere by then stays there.
  p.clock.advance(57 * 60_000);
  p.doc.activeElement = field;
  const before = p.doc.focused.length;
  stay(p).click();
  await settle();
  assert.equal(p.doc.focused.length, before);
  // From nowhere, it goes to the line that says so, and not to the top.
  p.doc.activeElement = null;
  p.clock.advance(57 * 60_000);
  stay(p).focus();
  stay(p).click();
  await spoken(p);
  assert.equal(p.doc.activeElement.textContent, "You're still signed in.");
});

// Its timer runs before the messages it missed are delivered.
test("a tab that was asleep forgets nothing before it has heard", () => {
  const clock = new Clock();
  const tabs = [];
  const removed = [];
  const storage = { getItem: () => null, setItem() {}, removeItem: (k) => k === "keyring.pins" && removed.push(k) };
  const a = idle({ clock, tabs, storage, script: ["pins.js", "app.js"] });
  tabs[0].asleep = true;
  clock.skip(50 * 60_000);
  idle({ clock, tabs });
  clock.skip(20 * 60_000);
  a.doc.dispatch("visibilitychange");
  clock.advance(0); // The timer that fell due while it slept.
  tabs[0].wake();
  clock.advance(5_000);
  assert.deepEqual(removed, []);
  assert.equal(notice(a).hidden, true, "used 20 minutes ago");
  clock.advance(45 * 60_000);
  assert.deepEqual(removed, ["keyring.pins"]);
});

test("synthetic key presses do not reset the idle timer", () => {
  const p = idle();
  p.clock.advance(56 * 60_000);
  p.doc.dispatch("keydown");
  p.body.dispatch("keydown");
  p.clock.advance(15_000);
  assert.equal(notice(p).hidden, false);
});

// The server renewed the session, and no page was loaded to say so.
test("a download keeps the page from saying the session ended", async () => {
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
    p.doc.dispatch("click", { target, isTrusted: true });
    await settle();
    p.clock.advance(15 * 60_000);
    assert.equal(notice(p).hidden, kept);
  }
  const p = idle();
  p.clock.advance(50 * 60_000);
  p.doc.dispatch("submit", { target: p.main, isTrusted: true });
  await settle();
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
  p.clock.advance(1_000);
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
  clock.skip(40 * 60_000);
  a.doc.dispatch("visibilitychange");
  assert.equal(a.body.hidden, true, "covered while waiting for the sleeping tab's messages");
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
  idle({ clock, tabs });
  assert.equal(a.body.hidden, true, "a late message cannot uncover a locked page");
  assert.deepEqual(a.assigned, ["/auth/sign-in?reason=expired"]);
});

// What was typed or shown stays on a page until somebody closes it, and the one
// who signed out may be leaving a shared computer.
test("signing out in one tab takes the others away once it is so", async () => {
  const clock = new Clock();
  const tabs = [];
  let over = false;
  const answer = () => Promise.resolve(over ? { status: 200, redirected: true } : { status: 204, redirected: false });
  const a = idle({ clock, tabs, fetch: answer });
  const b = page((h) => [h("form", { action: "/auth/sign-out", "data-signs-out": "" }), h("form", { action: "/v/kv" })], {
    clock, tabs, body: { "data-idle-seconds": "3600", "data-activity": "page-proof", "data-session": "s1" },
  });
  const [out, other] = b.doc.querySelectorAll("form");
  const after = async (form) => {
    b.doc.dispatch("submit", { target: form });
    clock.advance(2_000);
    await settle();
    return a.assigned;
  };
  assert.deepEqual(await after(other), []);
  assert.deepEqual(a.fetches, [], "nobody asks for nothing");
  assert.deepEqual(await after(out), [], "not yet, or Keyring refused to");
  assert.equal(a.fetches[0].opts.headers["X-Keyring-Check"], "page-proof");
  assert.equal(a.fetches[0].opts.headers["X-Keyring-Activity"], undefined);
  over = true;
  clock.advance(4_000);
  await settle();
  assert.deepEqual(a.assigned, ["/auth/signed-out"], "a slow one is asked about again");
});

test("a tab that timed out already left before a later sign-out", async () => {
  const clock = new Clock();
  const tabs = [];
  const a = idle({ clock, tabs, fetch: () => Promise.resolve({ status: 200, redirected: true }) });
  clock.advance(61 * 60_000);
  assert.equal(stay(a).hidden, true, "timed out");
  tabs[0].onmessage({ data: { out: true } });
  clock.advance(2_000);
  await settle();
  assert.deepEqual(a.assigned, ["/auth/sign-in?reason=expired"]);
});

test("a sign-out that never came is asked about four times", async () => {
  const clock = new Clock();
  const tabs = [];
  const a = idle({ clock, tabs, fetch: () => Promise.reject(new Error("offline")) });
  tabs[0].onmessage({ data: { out: true } });
  for (let i = 0; i < 10; i += 1) {
    clock.advance(20_000);
    await settle();
  }
  assert.equal(a.fetches.length, 4);
  assert.deepEqual(a.assigned, []);
});

// Only the page that a value was copied from can take it off the clipboard.
test("a tab with a value on it hides that at a sign-out, and stays", async () => {
  const clock = new Clock();
  const tabs = [];
  const a = page((h) => [h("section", { "data-reveal": "", "data-clear-after": "30" }, [
    h("textarea", { "data-secret-value": "", value: "s3cret" }),
    h("p", { "data-countdown": "" }, [h("span", { "data-countdown-secs": "" })]),
    h("p", { "data-countdown-announce": "" }),
    h("p", { "data-copy-status": "" }),
    h("a", { href: "/v/kv/secrets/db", "data-hide-link": "", text: "Hide" }),
  ])], {
    clock, tabs, body: { "data-idle-seconds": "3600", "data-activity": "page-proof", "data-session": "s1" },
    fetch: () => Promise.resolve({ status: 200, redirected: true }),
  });
  const field = a.main.querySelector("[data-secret-value]");
  assert.equal(field.hidden, false);
  tabs[0].onmessage({ data: { out: true } });
  clock.advance(2_000);
  await settle();
  assert.deepEqual([field.value, field.hidden], ["", true]);
  assert.deepEqual(a.assigned, []);
  assert.deepEqual(a.replaced, [], "a reload asks for the page that this is");
  await spoken(a);
  assert.match(notice(a).querySelector("p").textContent, /signed out in another tab\. Reload/);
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

test("only visible trusted activity asks to extend the session, bounded by total lifetime", async () => {
  const p = page(() => [], { body: { "data-session": "s1", "data-idle-seconds": "900",
    "data-remaining": "900", "data-lifetime": "1200", "data-activity": "form-proof" } });
  p.clock.advance(12 * 60_000);
  p.doc.dispatch("keydown", { isTrusted: false });
  p.doc.visibilityState = "hidden";
  p.doc.dispatch("pointerdown", { isTrusted: true });
  p.doc.visibilityState = "visible";
  assert.equal(p.fetches.length, 0);
  p.doc.dispatch("keydown", { isTrusted: true });
  p.doc.dispatch("keydown", { isTrusted: true });
  await settle();
  assert.equal(p.fetches.length, 1);
  assert.equal(p.fetches[0].opts.headers["X-Keyring-Activity"], "form-proof");
  p.clock.advance(4 * 60_000);
  assert.equal(notice(p).hidden, true);
  p.clock.advance(5 * 60_000);
  assert.deepEqual(p.assigned, ["/auth/sign-in?reason=expired"]);
});

test("a one minute idle limit still warns before it expires", () => {
  const p = idle({ body: { "data-idle-seconds": "60", "data-remaining": "60", "data-lifetime": "600" } });
  p.clock.advance(49_000);
  assert.equal(notice(p).hidden, false);
  assert.equal(stay(p).hidden, false);
});

test("loading a page near the maximum cannot buy time in either tab", async () => {
  const clock = new Clock();
  const tabs = [];
  const p = idle({ clock, tabs, body: { "data-session": "s1", "data-idle-seconds": "900",
    "data-remaining": "45", "data-lifetime": "45", "data-activity": "page-proof" } });
  await spoken(p);
  assert.match(notice(p).querySelector("p").textContent, /Save your work/);
  assert.equal(stay(p).hidden, true);
  clock.advance(10_000);
  idle({ clock, tabs, session: "s2" });
  p.doc.dispatch("keydown", { isTrusted: true });
  assert.equal(p.fetches.length, 0);
  clock.advance(36_000);
  assert.deepEqual(p.assigned, ["/auth/sign-in?reason=expired"]);
});

test("a passive load with seconds remaining and a failed renewal still expire on time", async () => {
  const p = idle({ body: { "data-session": "s1", "data-idle-seconds": "900",
    "data-remaining": "25", "data-lifetime": "9000", "data-activity": "page-proof" },
    fetch: () => Promise.resolve({ status: 500 }) });
  p.doc.dispatch("input", { isTrusted: true });
  await settle();
  assert.equal(p.fetches.length, 1);
  p.clock.advance(26_000);
  assert.equal(p.body.hidden, true);
  assert.deepEqual(p.assigned, ["/auth/sign-in?reason=expired"]);
});

test("a late keepalive cannot replace the result of Lock or Sign out", async () => {
  let resolve;
  const p = page(h => [h("form", { "data-signs-out": "" })], {
    body: { "data-idle-seconds": "900", "data-session": "s1", "data-activity": "page-proof" },
    fetch: () => new Promise(done => { resolve = done; }),
  });
  const form = p.doc.querySelector("form");
  p.doc.dispatch("pointerdown", { isTrusted: true, target: { form } });
  assert.equal(p.fetches.length, 0);
  p.doc.dispatch("keydown", { isTrusted: true });
  p.doc.dispatch("submit", { isTrusted: true, target: form });
  resolve({ status: 200, redirected: true });
  await settle();
  assert.deepEqual(p.assigned, []);
});

test("a renewed sign-in preserves work and warns before saving", async () => {
  const p = page(h => [h("input", { value: "draft" })], {
    body: { "data-idle-seconds": "900", "data-activity": "old", "data-continuity": "same" },
    fetch: () => Promise.resolve({ status: 409 })
  });
  p.doc.dispatch("keydown", { isTrusted: true });
  await spoken(p);
  assert.equal(p.fetches[0].opts.headers["X-Keyring-Continuity"], "same");
  assert.equal(p.main.querySelector("input").value, "draft");
  assert.match(notice(p).querySelector("p").textContent, /renewed.*Reload.*saving/);
  assert.deepEqual(p.assigned, []);
  p.clock.advance(902_000);
  assert.equal(p.body.hidden, true);
});

for (const via of ["deadline", "401", "redirect"]) {
  test("expiry wipes the reveal and waits for clipboard cleanup via " + via, async () => {
    const p = page(h => [h("section", { "data-reveal": "", "data-clear-after": "90" }, [
      h("textarea", { "data-secret-value": "", value: "sample" }),
      h("button", { "data-copy": "" }),
      h("p", { "data-countdown": "" }, [h("span", { "data-countdown-secs": "" })]),
      h("p", { "data-countdown-announce": "" }),
      h("p", { "data-copy-status": "" }),
    ])], { body: { "data-idle-seconds": "60", "data-activity": "old" },
      fetch: () => Promise.resolve(via === "401" ? { status: 401 } : { redirected: true }) });
    p.main.querySelector("button[data-copy]").click();
    await settle();
    let finish;
    p.clipboard.readText = () => new Promise(resolve => { finish = resolve; });
    if (via === "deadline") p.clock.advance(61_000);
    else p.doc.dispatch("keydown", { isTrusted: true });
    await spoken(p);
    assert.equal(p.main.querySelector("textarea").value, "");
    assert.equal(p.body.hidden, false);
    assert.match(notice(p).querySelector("p").textContent, /signed out/);
    assert.deepEqual(p.assigned, []);
    finish("sample");
    await settle();
    assert.equal(p.clipboard.text, "");
    assert.deepEqual(p.assigned, ["/auth/sign-in?reason=expired"]);
  });
}

test("navigation does not cancel the activity request", () => {
  const p = idle();
  p.doc.dispatch("pointerdown", { isTrusted: true });
  assert.equal(p.fetches[0].opts.keepalive, true);
});

test("a new tab triggers a passive check even during the input throttle", async () => {
  for (const status of [401, 409]) {
    const clock = new Clock();
    const tabs = [];
    const p = idle({ clock, tabs, body: { "data-session": "first", "data-idle-seconds": "900",
      "data-activity": "old", "data-continuity": "chain" },
      fetch: () => Promise.resolve({ status }) });
    idle({ clock, tabs, session: "second" });
    clock.advance(0);
    await spoken(p);
    assert.equal(p.fetches[0].opts.headers["X-Keyring-Check"], "old");
    assert.equal(p.fetches[0].opts.headers["X-Keyring-Continuity"], "chain");
    if (status === 409) assert.match(notice(p).querySelector("p").textContent, /renewed/);
    assert.equal(p.body.hidden, status === 401);
  }
});

test("sign-out retries through renewal even if the page already knows about it", async () => {
  for (const alreadyRenewed of [false, true]) {
    const tabs = [];
    let locked = false;
    const p = idle({ tabs, fetch: () => Promise.resolve(locked
      ? { status: 200, redirected: true } : { status: 409 }) });
    if (alreadyRenewed) {
      p.doc.dispatch("input", { isTrusted: true });
      await spoken(p);
    }
    tabs[0].onmessage({ data: { out: true } });
    p.clock.advance(2_000);
    await spoken(p);
    assert.match(notice(p).querySelector("p").textContent, /renewed/);
    locked = true;
    p.clock.advance(4_000);
    await settle();
    assert.deepEqual(p.assigned, ["/auth/signed-out"]);
  }
});

for (const result of ["confirmed", "failed", "maximum"]) {
  test("idle deadline with outstanding activity, " + result, async () => {
    let resolve;
    const p = page(h => [h("input", { value: "draft" })], {
      body: { "data-idle-seconds": "60", "data-activity": "proof",
        "data-lifetime": result === "maximum" ? "62" : "600" },
      fetch: () => new Promise(done => { resolve = done; })
    });
    p.clock.advance(59_900);
    p.doc.dispatch("input", { isTrusted: true });
    p.clock.advance(2_000);
    assert.equal(p.body.hidden, true);
    assert.deepEqual(p.assigned, []);
    if (result === "maximum") {
      p.clock.advance(100);
      assert.deepEqual(p.assigned, ["/auth/sign-in?reason=expired"]);
    }
    resolve({ status: result === "failed" ? 500 : 204 });
    await settle();
    assert.equal(p.body.hidden, result !== "confirmed");
    assert.deepEqual(p.assigned, result === "confirmed" ? [] : ["/auth/sign-in?reason=expired"]);
    if (result === "confirmed") assert.equal(p.main.querySelector("input").value, "draft");
  });
}
