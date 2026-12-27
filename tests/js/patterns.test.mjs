// The `pattern` attributes in templates/, compiled as browsers do: with the
// `v` flag, which refuses a plain hyphen at the end of a class. A pattern that
// doesn't compile is ignored, with an error in the console on every page.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const TEMPLATES = new URL("../../templates/", import.meta.url);

test("every pattern in the templates is one that browsers take", () => {
  const files = readdirSync(TEMPLATES, { recursive: true }).filter((f) => f.endsWith(".html"));
  const patterns = files.flatMap((f) =>
    [...readFileSync(new URL(f, TEMPLATES), "utf8").matchAll(/ pattern="([^"]*)"/g)].map((m) => m[1]),
  );
  assert.ok(patterns.length >= 3, patterns.join(" "));
  for (const p of patterns) assert.doesNotThrow(() => new RegExp(`^(?:${p})$`, "v"), p);
  const name = new RegExp(`^(?:${patterns.find((p) => p.includes("A-Z"))})$`, "v");
  assert.ok(name.test("db-password-1") && !name.test("db password") && !name.test("db_password"));
});
