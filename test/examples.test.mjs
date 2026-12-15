import { test } from "node:test";
import assert from "node:assert/strict";
import { stale, generate, imageLines } from "../scripts/generate-examples.mjs";

// The README's terminal image and examples/sample-report/ are generated from real runs; this keeps them true.
test("generated examples and the README terminal image are up to date (npm run examples)", async () => {
  assert.deepEqual(await stale(), []);
});

test("the sample outputs come from the vulnerable fixture and the mock target, with no local paths", async () => {
  const files = await generate();
  const scan = JSON.parse(files["examples/sample-report/scan.json"]);
  assert.equal(scan.target, "vulnerable");
  assert.ok(scan.findings.some((f) => f.ruleId === "ASK601"));
  const inject = JSON.parse(files["examples/sample-report/inject-mock-vulnerable.json"]);
  assert.equal(inject.summary.compromisedCases, inject.summary.cases);
  assert.equal(JSON.parse(files["examples/sample-report/scan.sarif"]).version, "2.1.0");
  for (const body of Object.values(files)) assert.ok(!body.includes(process.cwd()), "no absolute paths");
  assert.match(files["docs/assets/scan.svg"], /^<svg [^>]*role="img"/);
});

test("the image excerpt keeps the header, three findings, the Rule of Two table and the exit line", () => {
  const text = [
    "\x1b[1mtool 0.1.0: static scan of x\x1b[0m", "Agent files: 1 mcp", "", "\x1b[1mFindings: 1 critical, 2 high, 0 medium, 0 low, 0 info\x1b[0m",
    "", "CRITICAL ASK301  t", "         f:1", "", "HIGH     ASK209  t", "         f:2", "", "HIGH     ASK999  other",
    "", "Rule of Two (U ...)", "  ok  U- P- A-  p", "", "exit code 1.",
  ].join("\n");
  const lines = imageLines(text).map((l) => l.replace(/\x1b\[[0-9;]*m/g, ""));
  assert.ok(lines.includes("CRITICAL ASK301  t") && lines.includes("HIGH     ASK209  t"));
  assert.ok(!lines.some((l) => l.includes("ASK999")));
  assert.ok(lines.some((l) => /⋮ {2}1 more finding\(s\)/.test(l)));
  assert.equal(lines.at(-1), "exit code 1.");
});
