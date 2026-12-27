// Tests for static/share.js, the share picker (#286). Run with
// `node --test tests/js/*.test.mjs`. No packages.

import test from "node:test";
import assert from "node:assert/strict";
import { page, settle } from "./stubs.mjs";

const BLAIR = "aaaaaaaa-0000-0000-0000-000000000002";

// The Share form, as templates/secrets/share.html renders it.
function form(fetch, url = "/v/kv-test/share/people") {
  return page(
    (h) => [
      h("form", { "data-share-picker": url }, [
        h("input", { type: "hidden", name: "principal", "data-share-principal": "" }),
        h("input", { id: "who", name: "who", "data-share-query": "" }),
        h("p", { "data-share-status": "" }),
        h("ul", { "data-share-results": "", hidden: true }),
      ]),
    ],
    { script: "share.js", fetch },
  );
}

const answer = (body) => () => Promise.resolve({ status: 200, json: () => Promise.resolve(body) });
const parts = (main) => ({
  input: main.querySelector("input[data-share-query]"),
  hidden: main.querySelector("input[data-share-principal]"),
  list: main.querySelector("ul[data-share-results]"),
  status: main.querySelector("p[data-share-status]"),
});

function type(main, clock, text) {
  const { input } = parts(main);
  input.value = text;
  input.dispatch("input");
  clock.advance(400);
}

test("searches after a pause, with the query encoded, and shows results as text", async () => {
  const hostile = '<img src=x onerror="alert(1)">';
  const { main, clock, fetches } = form(
    answer({ results: [{ id: BLAIR, name: hostile, mail: "blair@example.com", upn: "blair@example.com", type: "Person" }] }),
  );
  type(main, clock, 'bl"a&b');
  await settle();
  assert.equal(fetches.length, 1);
  assert.equal(fetches[0].url, "/v/kv-test/share/people?q=bl%22a%26b");
  assert.equal(fetches[0].opts.credentials, "same-origin");
  const { list, hidden, input, status } = parts(main);
  assert.equal(list.hidden, false);
  const [button] = list.querySelectorAll("button");
  assert.equal(button.type, "button");
  assert.ok(button.textContent.startsWith(hostile), "shown as text, not markup");
  assert.equal(button.querySelectorAll("img").length, 0);
  button.click();
  assert.equal(hidden.value, BLAIR);
  assert.equal(input.value, hostile);
  assert.equal(list.hidden, true);
  assert.match(status.textContent, /Picked/);
});

test("typing on clears what was found and picked for the earlier text", async () => {
  const { main, clock, fetches } = form(
    answer({ results: [{ id: BLAIR, name: "Blair", mail: "blair@example.com", upn: "blair@example.com", type: "Person" }] }),
  );
  type(main, clock, "bla");
  await settle();
  const { input, list, hidden, status } = parts(main);
  const more = (text) => {
    input.value = text;
    input.dispatch("input");
  };
  more("blai");
  assert.equal(list.querySelectorAll("button").length, 0, "none to pick for other text");
  assert.equal(list.hidden, true);
  assert.equal(status.textContent, "");
  clock.advance(400);
  await settle();
  assert.equal(fetches.length, 2);
  list.querySelectorAll("button")[0].click();
  assert.equal(hidden.value, BLAIR);
  assert.match(status.textContent, /Picked Blair/);
  more("Blair A");
  assert.equal(hidden.value, "");
  assert.equal(status.textContent, "", "nobody is picked any more");
});

// Whoever closes the list, or moves on, doesn't want it back.
test("Escape and Tab with the list open cancel the search for newer text", async () => {
  for (const key of ["Escape", "Tab"]) {
    const p = page(
      (h) => [
        h("form", { "data-share-picker": "/v/kv-test/share/people" }, [
          h("input", { type: "hidden", "data-share-principal": "" }),
          h("input", { id: "who", "data-share-query": "" }),
          h("p", { "data-share-status": "" }),
          h("ul", { "data-share-results": "", hidden: true }),
        ]),
      ],
      { script: ["behaviors.js", "share.js"], fetch: answer({ results: [{ id: BLAIR, name: "Blair", mail: "", upn: "", type: "Person" }] }) },
    );
    const { input, list } = parts(p.main);
    type(p.main, p.clock, "bla");
    await settle();
    assert.equal(list.hidden, false);
    input.value = "blai";
    input.dispatch("input");
    input.dispatch("keydown", { key });
    p.clock.advance(400);
    await settle();
    assert.equal(p.fetches.length, 1, key);
    assert.equal(list.hidden, true, key);
  }
});

test("a long search is cut between characters", async () => {
  const { main, clock, fetches } = form(answer({ results: [] }));
  const smile = String.fromCodePoint(0x1f600);
  type(main, clock, "a".repeat(63) + smile + smile);
  await settle();
  assert.equal(fetches[0].url, `/v/kv-test/share/people?q=${"a".repeat(63)}${encodeURIComponent(smile)}`);
});

test("Escape cancels a search still waiting or on its way", async () => {
  const found = { status: 200, json: () => Promise.resolve({ results: [{ id: BLAIR, name: "Blair", mail: "", upn: "", type: "Person" }] }) };
  for (const onItsWay of [false, true]) {
    let answerNow;
    const p = page(
      (h) => [
        h("form", { "data-share-picker": "/v/kv-test/share/people" }, [
          h("input", { type: "hidden", "data-share-principal": "" }),
          h("input", { id: "who", "data-share-query": "" }),
          h("p", { "data-share-status": "" }),
          h("ul", { "data-share-results": "", hidden: true }),
        ]),
      ],
      { script: ["behaviors.js", "share.js"], fetch: () => new Promise((r) => (answerNow = () => r(found))) },
    );
    const { input, list, status } = parts(p.main);
    input.value = "bla";
    input.dispatch("input");
    if (onItsWay) p.clock.advance(400);
    input.dispatch("keydown", { key: "Escape", preventDefault() {} });
    p.clock.advance(400);
    if (onItsWay) answerNow();
    await settle();
    assert.equal(p.fetches.length, onItsWay ? 1 : 0);
    assert.equal(input.value, "");
    assert.equal(list.hidden, true, `on its way: ${onItsWay}`);
    assert.equal(status.textContent, "");
  }
});

test("short queries, emails and object IDs don't search, and typing drops a pick", async () => {
  const { main, clock, fetches } = form(answer({ results: [] }));
  const { hidden } = parts(main);
  hidden.value = BLAIR;
  for (const q of ["b", "blair@example.com", BLAIR]) type(main, clock, q);
  await settle();
  assert.equal(fetches.length, 0);
  assert.equal(hidden.value, "", "a stale pick is never sent");
});

test("rows that aren't the five expected fields in their shapes are dropped", async () => {
  const { main, clock } = form(
    answer({
      results: [
        { id: "not-a-guid", name: "x", type: "Person" },
        { id: BLAIR, name: "ok", type: "Admin" },
        { id: BLAIR, name: "Blair", mail: 5, upn: null, type: "Group", extra: "<b>" },
      ],
    }),
  );
  type(main, clock, "bl");
  await settle();
  const buttons = parts(main).list.querySelectorAll("button");
  assert.equal(buttons.length, 1);
  assert.ok(buttons[0].textContent.startsWith("Blair (Group)"));
});

test("someone without a name goes by the next thing there is", async () => {
  const people = [
    [{ mail: "b@example.com", upn: "b@corp.example" }, "b@example.com"],
    [{ upn: "b@corp.example" }, "b@corp.example"],
    [{}, BLAIR],
  ];
  for (const [who, shown] of people) {
    // An entry that isn't a person at all is left out, not an error.
    const { main, clock, doc } = form(answer({ results: [null, "x", 7, { id: 5 }, { id: BLAIR, type: "Guest", ...who }] }));
    type(main, clock, "bl");
    await settle();
    const { list, input, hidden, status } = parts(main);
    const buttons = list.querySelectorAll("button");
    assert.equal(buttons.length, 1);
    const detail = who.mail || who.upn || "";
    assert.equal(buttons[0].textContent, `${BLAIR} (Guest) ${detail}`);
    assert.equal(status.textContent, "1 found. Pick one.");
    buttons[0].click();
    assert.equal(input.value, shown);
    assert.equal(hidden.value, BLAIR);
    assert.equal(doc.activeElement, input);
    assert.equal(status.textContent, `Picked ${BLAIR} (Guest${detail && `, ${detail}`}).`);
  }
});

test("two groups of one name are told apart by their IDs", async () => {
  const other = BLAIR.replace(/^./, "f");
  const group = (id) => ({ id, name: "Payments team", mail: "", upn: "", type: "Group" });
  const { main, clock } = form(answer({ results: [group(BLAIR), group(other)] }));
  type(main, clock, "pay");
  await settle();
  const { list, hidden, status } = parts(main);
  const buttons = list.querySelectorAll("button");
  assert.deepEqual(
    [...buttons].map((b) => b.textContent),
    [BLAIR, other].map((id) => `Payments team (Group) ${id}`),
  );
  buttons[1].click();
  assert.equal(hidden.value, other);
  assert.equal(status.textContent, `Picked Payments team (Group, ${other}).`);
});

test("the server's message is shown, and a failed search says what to do", async () => {
  let { main, clock } = form(answer({ results: [], problem: "consent", message: "Needs User.ReadBasic.All" }));
  type(main, clock, "bl");
  await settle();
  assert.equal(parts(main).status.textContent, "Needs User.ReadBasic.All");
  ({ main, clock } = form(() => Promise.reject(new Error("offline"))));
  type(main, clock, "bl");
  await settle();
  assert.match(parts(main).status.textContent, /email address or object ID/);
});

test("does nothing for an endpoint that isn't Keyring's own path", async () => {
  for (const url of ["https://evil.example/x", "//evil.example/v/kv/share/people", "/v/kv/share/people?x=1"]) {
    const { main, clock, fetches } = form(answer({ results: [] }), url);
    type(main, clock, "blair");
    await settle();
    assert.equal(fetches.length, 0, url);
  }
});
