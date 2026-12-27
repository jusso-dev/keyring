// Tests for static/filter.js, the filter as you type on pages with a list. Run
// with `node --test tests/js/`. No packages: the browser parts touched here are
// hand-written stubs in stubs.mjs.

import test from "node:test";
import assert from "node:assert/strict";
import { page } from "./stubs.mjs";

// A list page as templates/secrets/list.html renders it.
function listPage(names, { paged = false, search = "" } = {}) {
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
  ], { script: "filter.js", search });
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

test("the live filter points at Apply when the page isn't the whole list", () => {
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

// What an earlier search left is all that this page can look through.
test("at zero it says when the server may find more", () => {
  const says = (opts) => {
    const p = listPage(["db-password"], opts);
    type(p, "api");
    p.clock.advance(300);
    return p.main.querySelector("[data-live-filter-empty]").textContent;
  };
  const all = "No secrets on this page match.";
  const past = `${all} Choose Apply to look past the last search.`;
  for (const [search, want] of [
    ["", all],
    ["?q=&tag=&show=", all],
    ["?q=db&tag=", past],
    ["?group=payments&q=db", past],
    // Apply keeps this one, so it would find no more.
    ["?q=&show=expired", all],
    ["?vaults=kv-a%2Ckv-b", all],
  ]) {
    assert.equal(says({ search }), want, search);
  }
  assert.equal(says({ paged: true, search: "?q=db" }), `${all} Choose Apply to search every page.`);
});

// The boxes of a bulk change, as templates/bulk/_form.html and the list have
// them.
function pickPage(names) {
  return page((h) => [
    h("form", { "data-live-filter": "t" }, [h("input", { type: "search" })]),
    h("details", { class: "bulk" }, [h("summary", { text: "With selected" })]),
    h("div", { class: "table-wrap" }, [
      h("table", { id: "t" }, [
        h("caption", { text: "Secrets in kv-test" }),
        h("thead", {}, [h("tr", {}, [h("th", { text: "Select" }), h("th", { text: "Name" })])]),
        h("tbody", {}, names.map((n) => h("tr", { "data-filter-text": n }, [
          h("td", {}, [h("input", { type: "checkbox", name: "item", value: n })]),
        ]))),
      ]),
    ]),
  ], { script: "filter.js" });
}
const heading = (p) => p.main.querySelector("thead input");
const boxes = (p) => p.main.querySelectorAll('tbody input[name="item"]');
const summary = (p) => p.main.querySelector("summary").textContent;
// A browser says `input`, which bubbles, and then `change`.
function tick(p, box, to) {
  box.checked = to;
  p.doc.dispatch("input", { target: box });
  box.dispatch("change");
}

test("one box ticks every row that shows, and says how many are ticked", () => {
  const p = pickPage(["db-password", "db-user", "api-key"]);
  const all = heading(p);
  assert.equal(all.getAttribute("aria-label"), "Select all that show on this page");
  assert.equal(summary(p), "With selected");
  tick(p, all, true);
  assert.deepEqual(boxes(p).map((b) => b.checked), [true, true, true]);
  assert.equal(summary(p), "With selected (3 ticked)");
  tick(p, boxes(p)[1], false);
  assert.deepEqual([all.checked, all.indeterminate], [false, true]);
  assert.equal(summary(p), "With selected (2 ticked)");
  tick(p, boxes(p)[1], true);
  assert.deepEqual([all.checked, all.indeterminate], [true, false]);
  tick(p, all, false);
  assert.equal(summary(p), "With selected");
});

test("a row that the filter hides is left as it is by the box, and is counted", () => {
  const p = pickPage(["db-password", "db-user", "api-key"]);
  boxes(p)[2].checked = true;
  p.win.dispatch("pageshow");
  assert.equal(summary(p), "With selected (1 ticked)", "Back brought it");
  assert.equal(heading(p).indeterminate, true);
  type(p, "db");
  p.doc.dispatch("input");
  assert.equal(heading(p).indeterminate, false, "none of those that show");
  tick(p, heading(p), true);
  assert.deepEqual(boxes(p).map((b) => b.checked), [true, true, true]);
  tick(p, heading(p), false);
  assert.deepEqual(boxes(p).map((b) => b.checked), [false, false, true]);
  assert.equal(summary(p), "With selected (1 ticked)");
});

test("a list with one row, or with nothing to tick, has no such box", () => {
  assert.equal(heading(pickPage(["one"])), null);
  assert.equal(listPage(["a", "b"]).main.querySelector("thead"), null);
});
