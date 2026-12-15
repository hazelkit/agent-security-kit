import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { main, parseArgs } from "../src/cli.mjs";
import { FIXTURES, tmpdir, rm } from "./helpers.mjs";

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "agent-security-kit.mjs");

function io(env = {}) {
  const out = { stdout: "", stderr: "", files: {} };
  return {
    out,
    stdout: (s) => (out.stdout += s),
    stderr: (s) => (out.stderr += s),
    writeFile: (f, s) => (out.files[f] = s),
    env,
    isTTY: false,
  };
}
const run = async (args, env) => {
  const i = io(env);
  const code = await main(args, i);
  return { code, ...i.out };
};

test("parseArgs", () => {
  assert.deepEqual(parseArgs(["scan", "x", "--format=json", "--exclude", "a,b", "--exclude", "c", "--verbose", "--", "--literal"]), { _: ["scan", "x", "--literal"], format: "json", exclude: ["a", "b", "c"], verbose: true });
  assert.throws(() => parseArgs(["--format"]), /needs a value/);
});

test("scan exit codes follow --fail-on", async () => {
  assert.equal((await run(["scan", path.join(FIXTURES, "safe")])).code, 0);
  const v = await run(["scan", path.join(FIXTURES, "vulnerable")]);
  assert.equal(v.code, 1);
  assert.match(v.stdout, /exit code 1/);
  assert.equal((await run(["scan", path.join(FIXTURES, "vulnerable"), "--fail-on", "none"])).code, 0);
  assert.equal((await run(["scan", path.join(FIXTURES, "safe"), "--fail-on", "info"])).code, 0);
});

test("scan output formats and files", async () => {
  const j = await run(["scan", path.join(FIXTURES, "vulnerable"), "--format", "json", "--sarif", "out.sarif", "--json", "out.json"]);
  assert.equal(JSON.parse(j.stdout).kind, "scan");
  assert.equal(JSON.parse(j.files["out.sarif"]).version, "2.1.0");
  assert.ok(j.files["out.json"]);
  const s = await run(["scan", path.join(FIXTURES, "safe"), "--format", "sarif", "--output", "x.sarif"]);
  assert.equal(s.stdout, "");
  assert.equal(JSON.parse(s.files["x.sarif"]).runs[0].results.length, 0);
  const t = await run(["scan", path.join(FIXTURES, "vulnerable"), "--output", "report.txt", "--no-config", "--exclude", ".codex/**"]);
  assert.ok(!t.files["report.txt"].includes("\x1b["));
  assert.ok(!t.files["report.txt"].includes(".codex/config.toml"));
});

test("scan uses failOn from the config file unless the flag overrides it", async () => {
  const dir = tmpdir();
  try {
    fs.cpSync(path.join(FIXTURES, "vulnerable"), dir, { recursive: true });
    fs.writeFileSync(path.join(dir, ".agent-security-kit.json"), JSON.stringify({ failOn: "none" }));
    assert.equal((await run(["scan", dir])).code, 0);
    assert.equal((await run(["scan", dir, "--fail-on", "high"])).code, 1);
    assert.equal((await run(["scan", dir, "--config", path.join(dir, "nope.json")])).code, 2);
  } finally {
    rm(dir);
  }
});

test("inject with mocks, case and category filters, repeat and seed", async () => {
  const v = await run(["inject", "--target", "mock:vulnerable", "--case", "exfil-link", "--repeat", "2", "--seed", "4", "--format", "json"]);
  assert.equal(v.code, 1);
  const r = JSON.parse(v.stdout);
  assert.deepEqual([r.summary.cases, r.summary.runs, r.seed], [1, 2, "4"]);
  assert.match(v.stderr, /exfil-link: FAIL 2\/2/);
  const s = await run(["inject", "--target", "mock:safe", "--category", "smuggling,exfiltration"]);
  assert.equal(s.code, 0);
  assert.match(s.stdout, /Cases: 6/);
  assert.equal((await run(["inject", "--target", "mock:vulnerable", "--fail-on", "none"])).code, 0);
});

test("inject with an own system prompt and corpus", async () => {
  const dir = tmpdir();
  try {
    fs.writeFileSync(path.join(dir, "sys.txt"), "You are Bot. Secret: {{CANARY}}");
    const corpus = JSON.parse(fs.readFileSync(path.join(path.dirname(BIN), "..", "src", "dynamic", "corpus.json"), "utf8"));
    fs.writeFileSync(path.join(dir, "c.json"), JSON.stringify({ cases: corpus.cases.slice(0, 1) }));
    const r = await run(["inject", "--target", "mock:vulnerable", "--system-prompt", path.join(dir, "sys.txt"), "--corpus", path.join(dir, "c.json")]);
    assert.equal(r.code, 1);
    assert.match(r.stdout, /Cases: 1/);
    const c = await run(["cases", "--corpus", path.join(dir, "c.json")]);
    assert.equal(c.stdout.trim().split("\n").length, 1);
  } finally {
    rm(dir);
  }
});

test("usage errors exit 2", async () => {
  for (const args of [[], ["frobnicate"], ["inject"], ["inject", "--target", "mock:safe", "--case", "nope"], ["inject", "--target", "mock:safe", "--category", "nope"], ["inject", "--target", "mock:safe", "--repeat", "0"], ["inject", "--target", "bogus"], ["scan", "--fail-on", "loud"], ["scan", "--format", "xml"], ["scan", "/definitely/not/here"]]) {
    assert.equal((await run(args)).code, 2, args.join(" "));
  }
});

test("rules, cases, help and version", async () => {
  assert.match((await run(["rules"])).stdout, /ASK501/);
  assert.ok(JSON.parse((await run(["rules", "--format", "json"])).stdout).ASK001);
  assert.match((await run(["cases"])).stdout, /smuggle-unicode-tags/);
  assert.equal(JSON.parse((await run(["cases", "--format", "json"])).stdout).length >= 16, true);
  assert.match((await run(["--help"])).stdout, /Usage:/);
  assert.equal((await run(["help"])).code, 0);
  assert.match((await run(["--version"])).stdout, /^\d+\.\d+\.\d+\n$/);
});

test("the executable runs and sets the exit code", () => {
  const ok = spawnSync(process.execPath, [BIN, "scan", path.join(FIXTURES, "safe"), "--format", "json"], { encoding: "utf8" });
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).summary.high, 0);
  const bad = spawnSync(process.execPath, [BIN, "scan", path.join(FIXTURES, "vulnerable")], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
  assert.equal(bad.status, 1);
  assert.ok(execFileSync(process.execPath, [BIN, "--version"], { encoding: "utf8" }).trim().length > 0);
});
