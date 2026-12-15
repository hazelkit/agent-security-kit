import { test } from "node:test";
import assert from "node:assert/strict";
import { parseJsonc, parseTomlSubset, parseFrontmatter, globMatch, shellSplit, redact, clip, lineOf } from "../src/util.mjs";

test("parseJsonc handles comments, trailing commas and strings with comment-like text", () => {
  const v = parseJsonc('﻿{\n // c\n "a": "http://x//y", /* b */ "b": [1, 2,],\n "c": "a,}" ,\n}');
  assert.deepEqual(v, { a: "http://x//y", b: [1, 2], c: "a,}" });
  assert.throws(() => parseJsonc("{ nope"));
});

test("parseTomlSubset reads tables, inline tables, arrays and dotted keys", () => {
  const { value, skipped } = parseTomlSubset(`# c
approval_policy = "never"
n = 1_000
ok = true
[mcp_servers.search]
command = 'npx'
args = [
  "-y", # comment
  "pkg@1.0.0",
]
env = { KEY = "v", "quoted key" = "w" }
[profiles."a.b"]
x.y = 2.5
[[array_tables]]
z = 1
bad = """multi"""
`);
  assert.equal(value.approval_policy, "never");
  assert.equal(value.n, 1000);
  assert.equal(value.ok, true);
  assert.deepEqual(value.mcp_servers.search, { command: "npx", args: ["-y", "pkg@1.0.0"], env: { KEY: "v", "quoted key": "w" } });
  assert.equal(value.profiles["a.b"].x.y, 2.5);
  assert.equal(skipped.length, 1);
  assert.equal(value.z, undefined);
});

test("parseTomlSubset escapes and errors", () => {
  const { value, skipped } = parseTomlSubset('a = "x\\ty\\u0041"\nb = @\n');
  assert.equal(value.a, "x\tyA");
  assert.equal(skipped.length, 1);
});

test("parseFrontmatter reads scalars, inline lists and block lists", () => {
  const { data, bodyStart } = parseFrontmatter("---\nname: \"x\"\nallowed-tools: [Read, Grep]\ntools:\n  - Bash\n  - Read\n---\nbody");
  assert.deepEqual(data, { name: "x", "allowed-tools": ["Read", "Grep"], tools: ["Bash", "Read"] });
  assert.equal(bodyStart, 8);
  assert.deepEqual(parseFrontmatter("no frontmatter").data, {});
  assert.deepEqual(parseFrontmatter("---\nunterminated: 1").data, {});
});

test("globMatch", () => {
  assert.ok(globMatch("test/fixtures/**", "test/fixtures/a/b.json"));
  assert.ok(globMatch("test/fixtures", "test/fixtures/a/b.json"));
  assert.ok(globMatch("**/.env", ".env"));
  assert.ok(globMatch("**/.env", "a/b/.env"));
  assert.ok(globMatch("*.md", "README.md"));
  assert.ok(!globMatch("*.md", "docs/README.md"));
  assert.ok(globMatch("src/?.js", "src/a.js"));
});

test("shellSplit", () => {
  assert.deepEqual(shellSplit(`node "a b.js" 'c d' e\\ f ""`), ["node", "a b.js", "c d", "e f", ""]);
});

test("redact, clip, lineOf", () => {
  assert.equal(redact("abcdefghijklmnop"), "abcd… (16 chars, redacted)");
  assert.equal(redact("abc"), "… (3 chars, redacted)");
  assert.equal(clip("a".repeat(200), 10).length, 10);
  assert.equal(lineOf("a\nb\nc", "c"), 3);
  assert.equal(lineOf("a", "zzz"), 1);
  assert.equal(lineOf("a", ""), 1);
});
