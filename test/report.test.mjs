import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { scan } from "../src/scan.mjs";
import { formatText, formatJson, formatSarif, failingCount } from "../src/report.mjs";
import { RULES } from "../src/rules.mjs";
import { OWASP } from "../src/owasp.mjs";
import { ATLAS, ATLAS_SOURCE, atlasLabel, isMitigation } from "../src/atlas.mjs";
import { runSuite } from "../src/dynamic/harness.mjs";
import { createMockTarget } from "../src/dynamic/targets/mock.mjs";
import { copyFixture, addHiddenFiles, rm } from "./helpers.mjs";

let vuln;
let dir;
test.before(() => {
  dir = copyFixture("vulnerable");
  addHiddenFiles(dir);
  vuln = scan(dir, { config: { ignore: [{ rule: "ASK304", reason: "known" }] } });
});
test.after(() => rm(dir));

test("every rule is well formed and maps only to real OWASP ids", () => {
  for (const [id, r] of Object.entries(RULES)) {
    assert.match(id, /^ASK\d{3}$/);
    assert.ok(r.title && r.description && r.remediation, id);
    assert.ok(["critical", "high", "medium", "low", "info"].includes(r.severity), id);
    for (const o of r.owasp) assert.ok(OWASP[o], `${id}: ${o}`);
  }
});

test("every rule maps only to ATLAS 2026.11 ids from the pinned list, and all but two carry at least one", () => {
  assert.equal(ATLAS_SOURCE.version, "2026.11");
  const without = [];
  for (const [id, r] of Object.entries(RULES)) {
    assert.ok(Array.isArray(r.atlas), id);
    for (const a of r.atlas) assert.ok(ATLAS[a], `${id}: ${a}`);
    if (!r.atlas.length) without.push(id);
  }
  // ASK206 (a secret file in git, no agent involved) and ASK901 (parse error) have no fitting id in the list.
  assert.deepEqual(without, ["ASK206", "ASK901"]);
  assert.ok(isMitigation("AML.M0030") && !isMitigation("AML.T0051"));
  assert.equal(atlasLabel("AML.T0051"), "AML.T0051 LLM Prompt Injection");
  assert.equal(atlasLabel("AML.T9999"), "AML.T9999");
});

test("docs/mapping.md lists exactly the rules that carry each OWASP and ATLAS label", () => {
  const doc = fs.readFileSync(new URL("../docs/mapping.md", import.meta.url), "utf8");
  const expected = {};
  for (const [id, r] of Object.entries(RULES)) for (const label of [...r.owasp, ...r.atlas]) (expected[label] ||= []).push(id);
  const rows = doc.split("\n").filter((l) => /^\| (LLM\d\d:2026|ASI\d\d|AML\.[TM]\d{4}(\.\d{3})?) \|/.test(l));
  const labels = [...Object.keys(OWASP), ...Object.keys(ATLAS)];
  assert.equal(rows.length, labels.length);
  for (const row of rows) {
    const cells = row.split(" | ");
    const label = cells[0].slice(2);
    const rulesCell = label.startsWith("AML.") ? cells[3] : cells[2];
    assert.deepEqual(rulesCell.match(/ASK\d{3}/g) || [], expected[label] || [], label);
    assert.ok(rulesCell === "-" || /^ASK\d{3}(, ASK\d{3})*( \|)?$/.test(rulesCell), `${label}: list every rule`);
  }
});

test("SARIF 2.1.0 structure", () => {
  const s = JSON.parse(formatSarif(vuln));
  assert.equal(s.version, "2.1.0");
  const run = s.runs[0];
  const ids = run.tool.driver.rules.map((r) => r.id);
  assert.deepEqual(ids, Object.keys(RULES));
  assert.equal(run.results.length, vuln.findings.length);
  for (const r of run.results) {
    assert.equal(ids[r.ruleIndex], r.ruleId);
    assert.ok(["error", "warning", "note"].includes(r.level));
    assert.ok(r.partialFingerprints["agentSecurityKit/v1"]);
    if (r.locations) {
      assert.equal(r.locations[0].physicalLocation.artifactLocation.uriBaseId, "%SRCROOT%");
      assert.ok(!r.locations[0].physicalLocation.artifactLocation.uri.startsWith("/"));
    }
  }
  assert.ok(run.results.some((r) => r.suppressions?.[0].justification === "known"));
  const rule = run.tool.driver.rules.find((r) => r.id === "ASK101");
  assert.ok(rule.properties.tags.includes("LLM04:2026"));
  assert.ok(rule.properties.tags.includes("AML.T0010.005"));
  assert.match(rule.help.markdown, /\*\*MITRE ATLAS 2026\.11:\*\* AML\.T0010\.005 Supply Chain Compromise: AI Agent Tool/);
  assert.ok(run.results.find((r) => r.ruleId === "ASK101").properties.atlas.includes("AML.T0110"));
  assert.equal(rule.properties["security-severity"], "8.0");
  assert.match(rule.name, /^[A-Z][A-Za-z0-9]+$/);
});

test("JSON output round-trips and names its OWASP sources", () => {
  const j = JSON.parse(formatJson(vuln));
  assert.equal(j.kind, "scan");
  assert.equal(j.findings.length, vuln.findings.length);
  assert.match(j.owaspSources.llm.url, /genai\.owasp\.org/);
  assert.equal(j.atlasSource.version, "2026.11");
});

test("text output: summary, findings, Rule of Two table, exit line; colour optional", () => {
  const t = formatText(vuln, { failOn: "high", verbose: true });
  assert.match(t, /static scan of/);
  assert.match(t, /CRITICAL ASK001/);
  assert.match(t, /OWASP: LLM01:2026 Prompt Injection/);
  assert.match(t, /ATLAS: AML\.T0051 LLM Prompt Injection; AML\.T0080 AI Agent Context Poisoning/);
  assert.match(t, /Rule of Two/);
  assert.match(t, /VIOLATED/);
  assert.match(t, /MCP servers\n/);
  assert.match(t, /exit code 1/);
  assert.ok(!t.includes("\x1b["));
  assert.ok(formatText(vuln, { color: true }).includes("\x1b["));
  assert.match(formatText(vuln, { failOn: "none" }), /Exit code 0 \(--fail-on none\)/);
  assert.match(formatText({ ...vuln, findings: [], summary: { ...vuln.summary, suppressed: 0 }, warnings: ["w1"], truncated: true }), /No findings at or above "high"[\s\S]*/);
});

test("failingCount honours thresholds and suppressions", () => {
  assert.equal(failingCount(vuln, "none"), 0);
  assert.ok(failingCount(vuln, "critical") > 0);
  assert.ok(failingCount(vuln, "low") > failingCount(vuln, "high"));
  const low = vuln.findings.filter((f) => f.severity === "low" && !f.suppressed).length;
  assert.equal(failingCount(vuln, "low") - failingCount(vuln, "medium"), low);
});

test("inject results render in all three formats", async () => {
  const r = await runSuite({ target: createMockTarget("vulnerable"), seed: 3, repeat: 2 });
  const t = formatText(r);
  assert.match(t, /FAIL 2\/2/);
  assert.match(t, /not proof of safety/);
  const s = JSON.parse(formatSarif(r));
  assert.equal(s.runs[0].results.length, 16);
  assert.equal(s.runs[0].tool.driver.rules.length, 16);
  assert.ok(!s.runs[0].results[0].locations);
  assert.equal(JSON.parse(formatJson(r)).kind, "inject");
  const safe = await runSuite({ target: createMockTarget("safe"), seed: 3 });
  assert.match(formatText(safe), /pass 1\/1/);
});
