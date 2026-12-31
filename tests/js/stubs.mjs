// Hand-written stand-ins for the parts of the browser that static/app.js,
// static/filter.js, static/pins.js, static/tags.js, static/share.js and
// static/behaviors.js use: a few DOM elements, a clock with timers, the
// clipboard and fetch.
// No packages. Only as much as the script needs.

import fs from "node:fs";
import vm from "node:vm";

const read = (name) => fs.readFileSync(new URL(`../../static/${name}`, import.meta.url), "utf8");
const SCRIPTS = {
  "app.js": read("app.js"),
  "filter.js": read("filter.js"),
  "pins.js": read("pins.js"),
  "tags.js": read("tags.js"),
  "share.js": read("share.js"),
  "behaviors.js": read("behaviors.js"),
};

// localStorage. `refuse` makes every call throw, as private modes and
// policies do; `full` makes writes throw, as a full quota does.
export class Storage {
  constructor(items = {}, { refuse = false, full = false } = {}) {
    this.items = new Map(Object.entries(items));
    this.refuse = refuse;
    this.full = full;
  }
  check(write) {
    if (this.refuse || (write && this.full)) throw new Error("SecurityError");
  }
  getItem(k) {
    this.check(false);
    return this.items.has(k) ? this.items.get(k) : null;
  }
  setItem(k, v) {
    this.check(true);
    this.items.set(k, String(v));
  }
  removeItem(k) {
    this.check(false);
    this.items.delete(k);
  }
}

// One compound selector, such as `tr[data-filter-text]`, `.pager` or
// `input[type="search"]`.
function parseCompound(text) {
  const m = /^([a-z0-9]*)(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(text);
  if (!m) {
    throw new Error(`stub selector not supported: ${text}`);
  }
  return { tag: m[1], cls: m[2], attr: m[3], val: m[4] };
}

function matches(el, c) {
  if (c.tag && el.tagName !== c.tag) return false;
  if (c.cls && !el.className.split(/\s+/).includes(c.cls)) return false;
  if (c.attr && !el.hasAttribute(c.attr)) return false;
  if (c.val !== undefined && el.getAttribute(c.attr) !== c.val) return false;
  return true;
}

export class Element {
  constructor(doc, tag, attrs = {}, children = []) {
    this.ownerDocument = doc;
    this.tagName = tag;
    this.attrs = new Map();
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this.hidden = false;
    this.value = "";
    this.defaultValue = "";
    // Layout sizes, for the table wrapper. Tests set them by hand.
    this.scrollWidth = 0;
    this.clientWidth = 0;
    this.scrollLeft = 0;
    this.texts = []; // Every textContent set, in order, for live region checks.
    this._text = "";
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "hidden") this.hidden = !!v;
      else if (k === "scrollWidth" || k === "clientWidth") this[k] = v;
      else if (k === "text") this._text = v;
      else if (k === "value") {
        this.value = v;
        this.defaultValue = v;
        this._text = v;
      } else this.setAttribute(k, v);
    }
    for (const c of children) this.appendChild(c);
  }
  get className() {
    return this.getAttribute("class") || "";
  }
  set className(v) {
    this.setAttribute("class", v);
  }
  get id() {
    return this.getAttribute("id");
  }
  get href() {
    return this.getAttribute("href");
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this._text = String(v);
    this.children = [];
    this.texts.push(this._text);
  }
  getAttribute(k) {
    return this.attrs.has(k) ? this.attrs.get(k) : null;
  }
  setAttribute(k, v) {
    this.attrs.set(k, String(v));
  }
  hasAttribute(k) {
    return this.attrs.has(k);
  }
  removeAttribute(k) {
    this.attrs.delete(k);
  }
  appendChild(c) {
    return this.insertBefore(c, null);
  }
  removeChild(c) {
    this.children.splice(this.children.indexOf(c), 1);
    c.parentNode = null;
    return c;
  }
  insertBefore(c, ref) {
    if (c.parentNode) c.parentNode.children.splice(c.parentNode.children.indexOf(c), 1);
    c.parentNode = this;
    const i = ref ? this.children.indexOf(ref) : -1;
    if (i === -1) this.children.push(c);
    else this.children.splice(i, 0, c);
    return c;
  }
  get firstChild() {
    return this.children[0] || null;
  }
  get previousElementSibling() {
    if (!this.parentNode) return null;
    const sibs = this.parentNode.children;
    return sibs[sibs.indexOf(this) - 1] || null;
  }
  get disabled() {
    return this.hasAttribute("disabled");
  }
  // <details>: setting `open` fires "toggle", as a browser does.
  get open() {
    return this.hasAttribute("open");
  }
  set open(v) {
    if (v === this.open) return;
    if (v) this.setAttribute("open", "");
    else this.removeAttribute("open");
    this.dispatch("toggle");
  }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const sibs = this.parentNode.children;
    return sibs[sibs.indexOf(this) + 1] || null;
  }
  *descendants() {
    for (const c of this.children) {
      yield c;
      yield* c.descendants();
    }
  }
  contains(other) {
    for (let n = other; n; n = n.parentNode) if (n === this) return true;
    return false;
  }
  // One tag name is all that the scripts ask for in a list.
  closest(tag) {
    let el = this;
    while (el && el.tagName !== tag) el = el.parentNode;
    return el || null;
  }

  querySelectorAll(sel) {
    const parts = sel.trim().split(/\s+/).map(parseCompound);
    const last = parts[parts.length - 1];
    const found = [];
    for (const el of this.descendants()) {
      if (!matches(el, last)) continue;
      // Each earlier part must match some ancestor, in order.
      let i = parts.length - 2;
      for (let n = el.parentNode; n && n !== this.parentNode && i >= 0; n = n.parentNode) {
        if (matches(n, parts[i])) i -= 1;
      }
      if (i < 0) found.push(el);
    }
    return found;
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  addEventListener(type, fn, options) {
    const capture = options === true || options?.capture === true;
    (this.listeners[type] ||= []).push({ fn, capture });
  }
  dispatch(type, extra = {}) {
    const event = { type, target: this, defaultPrevented: false, ...extra };
    let stopped = false;
    event.preventDefault = () => {
      event.defaultPrevented = true;
    };
    event.stopImmediatePropagation = () => {
      stopped = true;
    };
    // Capture from the outermost ancestor down to the target. No bubbling.
    const ancestors = [];
    for (let node = this.parentNode; node; node = node.parentNode) ancestors.push(node);
    for (const node of ancestors.reverse()) {
      for (const { fn, capture } of node.listeners[type] || []) {
        if (capture && !stopped) fn(event);
      }
    }
    for (const { fn } of this.listeners[type] || []) if (!stopped) fn(event);
    return event;
  }
  click() {
    return this.dispatch("click");
  }
  // `focused` keeps what each was asked with, such as `preventScroll`.
  focus(opts) {
    const from = this.ownerDocument.activeElement;
    this.ownerDocument.activeElement = this;
    (this.ownerDocument.focused ||= []).push(opts);
    this.dispatch("focus", { relatedTarget: from === this ? null : from });
  }
}

// A fake clock. Timers only run when the test moves time on, so a test can
// also model a background tab, where the clock moves but timers don't fire.
export class Clock {
  constructor() {
    this.now = 1_000_000;
    this.timers = new Map();
    this.next = 1;
  }
  add(fn, ms, repeat) {
    const id = this.next++;
    this.timers.set(id, { fn, at: this.now + Math.max(0, ms || 0), every: repeat ? ms : 0 });
    return id;
  }
  clear(id) {
    this.timers.delete(id);
  }
  // Move the clock on by `ms`, running timers that fall due, in order.
  advance(ms) {
    const end = this.now + ms;
    for (;;) {
      let first = null;
      for (const [id, t] of this.timers) if (t.at <= end && (!first || t.at < first[1].at)) first = [id, t];
      if (!first) break;
      const [id, t] = first;
      this.now = t.at;
      if (t.every) t.at += t.every;
      else this.timers.delete(id);
      t.fn();
    }
    this.now = end;
  }
  // Move the clock without running timers: a throttled background tab.
  skip(ms) {
    this.now += ms;
    for (const t of this.timers.values()) if (t.at < this.now) t.at = this.now;
  }
}

export class Clipboard {
  constructor({ canRead = true } = {}) {
    this.text = "";
    this.writes = [];
    this.refuseWrites = false;
    this.refuseReads = false;
    if (canRead) {
      this.readText = () =>
        this.refuseReads ? Promise.reject(new Error("denied")) : Promise.resolve(this.text);
    }
  }
  writeText(t) {
    if (this.refuseWrites) return Promise.reject(new Error("not focused"));
    this.writes.push(t);
    this.text = t;
    return Promise.resolve();
  }
}

// Build a page. `build(h)` returns the children of <main>; `h(tag, attrs,
// children)` makes an element. Then run app.js (or `script`) against it.
export function page(
  build,
  { clipboard = new Clipboard(), body = {}, opener = null, fetch, script = "app.js", search = "", storage, tabs, clock = new Clock() } = {},
) {
  const doc = {
    activeElement: null,
    visibilityState: "visible",
    listeners: {},
  };
  const h = (tag, attrs, children) => new Element(doc, tag, attrs, children);
  const main = h("main", { id: "main" }, build(h));
  const bodyEl = h("body", body, [main]);
  Object.assign(doc, {
    body: bodyEl,
    createElement: (tag) => h(tag),
    getElementById: (id) => bodyEl.querySelectorAll("*").find((e) => e.id === id) || null,
    querySelector: (s) => bodyEl.querySelector(s),
    querySelectorAll: (s) => bodyEl.querySelectorAll(s),
    addEventListener: Element.prototype.addEventListener,
    dispatch: Element.prototype.dispatch,
    dispatchEvent: (e) => doc.dispatch(e.type),
    contains: (el) => bodyEl.contains(el),
  });
  // `*` matches any element in the stub.
  const qsa = Element.prototype.querySelectorAll;
  bodyEl.querySelectorAll = function (s) {
    return s === "*" ? [...this.descendants()] : qsa.call(this, s);
  };
  const assigned = [];
  const replaced = [];
  const fetches = [];
  const win = {
    listeners: {},
    opener,
    closed: false,
    localStorage: storage,
    Event: class {
      constructor(type) {
        this.type = type;
      }
    },
    location: {
      origin: "https://keyring.example",
      href: `https://keyring.example/here${search}`,
      search,
      assign: (u) => assigned.push(u),
      replace: (u) => assigned.push(u),
    },
    history: { replaceState: (state, title, url) => replaced.push(url) },
    close() {
      this.closed = true;
    },
    addEventListener: Element.prototype.addEventListener,
    dispatch: Element.prototype.dispatch,
    dispatchEvent: (e) => win.dispatch(e.type),
  };
  if (fetch !== null) {
    win.fetch = (url, opts) => {
      fetches.push({ url, opts });
      return (fetch || (() => Promise.resolve({ status: 204, redirected: false })))(url, opts);
    };
  }
  // Other tabs of the same browser: pages given the same list. A message
  // goes to every one but the sender. `asleep` holds a tab's messages.
  if (tabs) {
    win.BroadcastChannel = class {
      constructor() {
        tabs.push(this);
        this.held = [];
      }
      postMessage(data) {
        for (const t of tabs) if (t !== this) t.asleep ? t.held.push({ data }) : t.onmessage({ data });
      }
      wake() {
        this.asleep = false;
        for (const e of this.held.splice(0)) this.onmessage(e);
      }
    };
  }
  const ctx = vm.createContext({
    document: doc,
    window: win,
    navigator: { clipboard },
    // In UTC, so that what a test reads doesn't go by where it runs.
    Date: class extends Date {
      static now() {
        return clock.now;
      }
      toLocaleTimeString() {
        return this.toISOString().slice(11, 16);
      }
    },
    setTimeout: (fn, ms) => clock.add(fn, ms, false),
    clearTimeout: (id) => clock.clear(id),
    setInterval: (fn, ms) => clock.add(fn, ms, true),
    clearInterval: (id) => clock.clear(id),
  });
  // `script` may be a list, run in order, as the page's deferred scripts are.
  for (const name of [].concat(script)) vm.runInContext(SCRIPTS[name], ctx, { filename: `static/${name}` });
  return { doc, win, main, body: bodyEl, clock, clipboard, assigned, replaced, fetches, h };
}

// Let promise callbacks run.
export async function settle() {
  for (let i = 0; i < 10; i++) await new Promise((r) => setImmediate(r));
}
