import { test } from "node:test";
import assert from "node:assert/strict";
import { judgeRule, splitToolList } from "../src/checks/capabilities.mjs";
import { checkClaudeSettings, checkVscodeSettings, checkCodexConfig, checkSkillGrant, readDenied, ruleCovers, selfEditFindings } from "../src/checks/permissions.mjs";
import { emptyLegs, legsFromRules } from "../src/checks/ruleoftwo.mjs";
import { make } from "./helpers.mjs";

test("judgeRule", () => {
  assert.equal(judgeRule("Bash").shell, "unrestricted");
  assert.equal(judgeRule("Bash(*)").shell, "unrestricted");
  assert.equal(judgeRule("Bash(:*)").shell, "unrestricted");
  assert.equal(judgeRule("Bash(python3:*)").shell, "interpreter");
  assert.equal(judgeRule("Bash(/usr/bin/node *)").shell, "interpreter");
  assert.equal(judgeRule("Bash(npm run test:*)").shell, null);
  assert.equal(judgeRule("Bash(npm:*)").shell, "interpreter");
  assert.equal(judgeRule("Bash(npm exec:*)").shell, "interpreter");
  assert.equal(judgeRule("Bash(git status:*)").shell, null);
  assert.equal(judgeRule("Bash(curl:*)").shell, "downloader");
  // DNS tools resolve any name they are given (CVE-2025-55284); only rules with free arguments count.
  for (const r of ["Bash(ping:*)", "Bash(dig:*)", "Bash(nslookup *)", "Bash(host:*)", "Bash(dig +short*)"]) assert.equal(judgeRule(r).shell, "dns", r);
  assert.equal(judgeRule("Bash(ping:*)").network, true);
  assert.equal(judgeRule("Bash(dig +short example.com)").shell, null);
  assert.equal(judgeRule("Bash(nc:*)").shell, "downloader");
  assert.equal(judgeRule("WebFetch").network, true);
  assert.equal(judgeRule("WebFetch(domain:docs.example.com)").network, false);
  assert.equal(judgeRule("WebSearch").untrusted, true);
  assert.deepEqual(judgeRule("mcp__github").mcp, { server: "github", tool: "*" });
  assert.deepEqual(judgeRule("mcp__github__*").mcp, { server: "github", tool: "*" });
  assert.deepEqual(judgeRule("mcp__github__get_issue").mcp, { server: "github", tool: "get_issue" });
  assert.deepEqual(judgeRule("mcp__*").mcp, { server: "*", tool: "*" });
  assert.equal(judgeRule("!!").tool, "!!");
  assert.deepEqual(splitToolList(["Bash(git add:*), Read", "Grep"]), ["Bash(git add:*)", "Read", "Grep"]);
});

test("deny rules cover secret files like gitignore patterns", () => {
  assert.ok(readDenied(".env", ["Read(./.env)"]));
  assert.ok(readDenied("app/.env", ["Read(.env)"]));
  assert.ok(readDenied("app/.env.local", ["Read(**/.env*)"]));
  assert.ok(readDenied("secrets/a.pem", ["Read(./secrets/**)"]));
  assert.ok(readDenied("x/y", ["Read"]));
  assert.ok(!readDenied(".env", ["Edit(./.env)"]));
  assert.ok(!readDenied(".env", ["Read(~/.env)"]));
  assert.ok(!readDenied("app/.env", ["Read(./.env)"]));
  assert.equal(ruleCovers("/", "a"), false);
});

const settings = (json) => checkClaudeSettings({ rel: ".claude/settings.json", text: JSON.stringify(json, null, 2) }, json, make);
const ids = (r) => r.findings.map((f) => f.ruleId);

test("Claude settings: each risky grant is reported once", () => {
  const r = settings({ permissions: { allow: ["Bash", "Bash(node:*)", "Bash(wget:*)", "WebFetch", "mcp__*", "mcp__slack", "Read(//**)", "Read(~/.aws/credentials)", "Write(.github/workflows/ci.yml)", "Edit"], defaultMode: "bypassPermissions", additionalDirectories: ["/home/someone", "./sub"] }, enableAllProjectMcpServers: true });
  assert.deepEqual(ids(r).sort(), ["ASK106", "ASK201", "ASK202", "ASK202", "ASK203", "ASK203", "ASK205", "ASK205", "ASK205", "ASK207", "ASK208", "ASK208"].sort());
  assert.equal(r.findings.find((f) => f.message.includes("mcp__*")).severity, "medium");
  assert.equal(r.profile.defaultMode, "bypassPermissions");
});

test("Claude settings: DNS tools are network egress (ASK203) and give only the act leg", () => {
  const r = settings({ permissions: { allow: ["Bash(ping:*)", "Bash(dig +short example.com)"] } });
  assert.deepEqual(ids(r), ["ASK203"]);
  assert.match(r.findings[0].message, /through DNS \(CVE-2025-55284\)/);
  const legs = emptyLegs();
  legsFromRules(legs, r.profile.allow);
  assert.deepEqual([legs.untrusted.length, legs.private.length, legs.act.length], [0, 0, 1]);
});

test("Claude settings: enabledMcpjsonServers is reported in shared settings, not in local settings (ASK106)", () => {
  const json = { enabledMcpjsonServers: ["github", "fetch"] };
  const shared = settings(json);
  assert.deepEqual(ids(shared), ["ASK106"]);
  assert.match(shared.findings[0].message, /approves 2 project MCP server\(s\).*github, fetch/);
  assert.equal(shared.findings[0].line, 2);
  const local = checkClaudeSettings({ rel: ".claude/settings.local.json", text: JSON.stringify(json) }, json, make);
  assert.deepEqual(ids(local), []);
  assert.deepEqual(ids(settings({ enabledMcpjsonServers: [] })), []);
  const many = settings({ enabledMcpjsonServers: Array.from({ length: 10 }, (_, i) => `s${i}`) });
  assert.match(many.findings[0].message, /s7 and 2 more/);
});

test("Claude settings: only rules that name agent config are judged per file; broad edit grants are judged against real files", () => {
  assert.deepEqual(ids(settings({ permissions: { allow: ["Edit"], deny: ["Edit(.claude/**)"] } })), []);
  assert.deepEqual(ids(settings({ permissions: { defaultMode: "acceptEdits" } })), []);
  assert.deepEqual(ids(settings({ permissions: { allow: ["Edit(src/**)", "Bash(npm run lint)"] } })), []);
  assert.deepEqual(ids(settings({})), []);
  assert.equal(settings({ permissions: { allow: ["Edit(.mcp.json)"] } }).profile.allow[0].selfConfig, true);
});

test("selfEditFindings: broad edit grants that reach auto-run files without a deny rule", () => {
  const files = [".claude/hooks/guard.mjs", ".claude/settings.json", ".github/workflows/ci.yml", ".mcp.json"];
  const prof = (json) => settings(json).profile;
  const run = (...ps) => selfEditFindings(ps, files, make);
  const all = run(prof({ permissions: { allow: ["Edit(/**)"] } }));
  assert.equal(all.length, 1);
  assert.equal(all[0].ruleId, "ASK207");
  assert.equal(all[0].severity, "medium");
  assert.match(all[0].message, /4 file\(s\)/);
  assert.equal(all[0].line, 4);
  const accept = run(prof({ permissions: { defaultMode: "acceptEdits" } }));
  assert.equal(accept.length, 1);
  assert.match(accept[0].message, /defaultMode acceptEdits/);
  // A deny rule in another settings file of the same project protects the files.
  assert.deepEqual(run(prof({ permissions: { allow: ["Edit"] } }), prof({ permissions: { deny: ["Edit(./.claude/**)", "Edit(./.mcp.json)", "Edit(./.github/**)"] } })), []);
  const partly = run(prof({ permissions: { allow: ["Edit"], deny: ["Edit(.claude/**)"] } }));
  assert.match(partly[0].message, /2 file\(s\).*\.github\/workflows\/ci\.yml, \.mcp\.json/);
  assert.deepEqual(run(prof({ permissions: { allow: ["Edit(src/**)", "Read"] } })), []);
  // Rules that name config directly were already reported by checkClaudeSettings and are not repeated.
  assert.deepEqual(run(prof({ permissions: { allow: ["Edit(.claude/**)"] } })), []);
  const many = selfEditFindings([prof({ permissions: { allow: ["Write"] } })], Array.from({ length: 8 }, (_, i) => `.claude/agents/a${i}.md`), make);
  assert.match(many[0].message, /8 file\(s\).*a5\.md and 2 more\.$/);
});

test("VS Code and Codex settings", () => {
  assert.deepEqual(checkVscodeSettings({ rel: "s.json", text: "" }, { "chat.tools.global.autoApprove": true }, make).map((f) => f.ruleId), ["ASK201"]);
  assert.deepEqual(checkVscodeSettings({ rel: "s.json", text: "" }, {}, make), []);
  const codex = (cfg) => checkCodexConfig({ rel: "c.toml", text: "" }, cfg, make).map((f) => `${f.ruleId}:${f.severity ?? ""}`);
  assert.deepEqual(codex({ approval_policy: "never", sandbox_mode: "danger-full-access" }), ["ASK201:"]);
  assert.deepEqual(codex({ sandbox_mode: "danger-full-access" }), ["ASK201:medium"]);
  assert.deepEqual(codex({ approval_policy: "never", sandbox_mode: "workspace-write" }), []);
  assert.deepEqual(codex({ profiles: { yolo: { approval_policy: "never", sandbox_mode: "danger-full-access" }, x: null } }), ["ASK201:"]);
});

test("skill and command grants", () => {
  const skill = (fm, kind = "skill") => checkSkillGrant({ rel: "skills/x/SKILL.md", kind, text: `---\n${fm}\n---\nbody` }, make);
  assert.deepEqual(skill("name: x\nallowed-tools: Bash, Read").findings.map((f) => f.ruleId), ["ASK401"]);
  assert.match(skill("allowed-tools: Bash(python:*)").findings[0].message, /python can run arbitrary code/);
  assert.match(skill("allowed-tools: Bash", "command").findings[0].message, /^Command/);
  assert.deepEqual(skill("allowed-tools: Read, Bash(git status:*)").findings, []);
  assert.equal(skill("name: x").grant, null);
  assert.equal(skill("allowed-tools:\n  - Read").grant.rules.length, 1);
});
