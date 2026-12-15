// Static scan of an agent setup in a repository.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { discover } from "./discover.mjs";
import { rule, severityRank, SEVERITIES } from "./rules.mjs";
import { parseJsonc, parseTomlSubset, globMatch, lineOf, clip } from "./util.mjs";
import { checkText, findConfigSecrets } from "./checks/text.mjs";
import { normalizeServers, checkServer } from "./checks/mcp.mjs";
import { checkClaudeSettings, checkVscodeSettings, checkCodexConfig, checkSkillGrant, readDenied, selfEditFindings } from "./checks/permissions.mjs";
import { collectHooks, checkHooks } from "./checks/hooks.mjs";
import { checkAutomation, analyzeWorkflow, workflowFindings } from "./checks/automation.mjs";
import { serverLegs } from "./checks/capabilities.mjs";
import { claudeProjectProfile, clientProfile, headlessProfile, workflowProfile, legsFromRules, verdict, legSummary } from "./checks/ruleoftwo.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const VERSION = JSON.parse(fs.readFileSync(path.join(HERE, "..", "package.json"), "utf8")).version;
export const CONFIG_FILE = ".agent-security-kit.json";

// ---- configuration --------------------------------------------------------------------------------------------------
export function normalizeConfig(raw = {}, warnings = []) {
  const known = new Set(["exclude", "ignore", "mcpCapabilities", "failOn", "$schema"]);
  for (const k of Object.keys(raw)) if (!known.has(k)) warnings.push(`unknown config key "${k}" ignored`);
  const cfg = { exclude: [], ignore: [], mcpCapabilities: {}, failOn: null };
  if (Array.isArray(raw.exclude)) cfg.exclude = raw.exclude.map(String);
  if (Array.isArray(raw.ignore)) {
    for (const i of raw.ignore) {
      if (!i || typeof i !== "object" || (!i.rule && !i.path)) { warnings.push("ignore entries need a rule, a path or both"); continue; }
      if (!i.reason) warnings.push(`ignore entry ${i.rule || ""} ${i.path || ""} has no reason; add one so reviewers know why`);
      cfg.ignore.push({ rule: i.rule ? String(i.rule) : null, path: i.path ? String(i.path) : null, reason: i.reason ? String(i.reason) : "no reason given" });
    }
  }
  if (raw.mcpCapabilities && typeof raw.mcpCapabilities === "object") cfg.mcpCapabilities = raw.mcpCapabilities;
  if (raw.failOn) {
    if ([...SEVERITIES, "none"].includes(raw.failOn)) cfg.failOn = raw.failOn;
    else warnings.push(`failOn "${raw.failOn}" is not a severity; ignored`);
  }
  return cfg;
}

export function loadConfig(root, { configPath = null, noConfig = false } = {}) {
  const warnings = [];
  if (noConfig) return { config: normalizeConfig({}, warnings), configFile: null, warnings };
  const file = configPath ? path.resolve(configPath) : path.join(root, CONFIG_FILE);
  if (!fs.existsSync(file)) {
    if (configPath) throw new Error(`config file not found: ${configPath}`);
    return { config: normalizeConfig({}, warnings), configFile: null, warnings };
  }
  let raw;
  try { raw = parseJsonc(fs.readFileSync(file, "utf8")); } catch (e) { throw new Error(`cannot parse ${path.basename(file)}: ${e.message}`); }
  return { config: normalizeConfig(raw, warnings), configFile: path.relative(root, file) || path.basename(file), warnings };
}

// ---- helpers ------------------------------------------------------------------------------------------------------------
function makeFinding(ruleId, f) {
  const r = rule(ruleId);
  const finding = {
    ruleId, title: r.title, severity: f.severity || r.severity, message: f.message, file: f.file ?? null, line: f.line ?? null,
    evidence: f.evidence ?? null, owasp: r.owasp, atlas: r.atlas, remediation: r.remediation, references: r.references,
  };
  finding.fingerprint = crypto.createHash("sha256").update(`${ruleId}|${finding.file}|${finding.evidence ?? finding.message}`).digest("hex").slice(0, 32);
  return finding;
}

const posixDir = (rel) => path.posix.dirname(rel);
const AUTO_RUN_KINDS = new Set(["settings", "hooks", "mcp", "plugin", "gemini-settings", "vscode-settings"]);
const isUnder = (rel, dir) => dir === "." || rel === dir || rel.startsWith(`${dir}/`);
const relTo = (rel, dir) => (dir === "." ? rel : rel.slice(dir.length + 1));

function mcpClient(rel) {
  if (/(^|\/)\.mcp\.json$/.test(rel)) return "claude";
  if (/\.cursor\/mcp\.json$/.test(rel)) return "cursor";
  if (/\.vscode\/mcp\.json$/.test(rel)) return "vscode";
  if (/\.roo\/mcp\.json$/.test(rel)) return "roo";
  if (/\.amazonq\/mcp\.json$/.test(rel)) return "amazonq";
  if (/\.kiro\/settings\/mcp\.json$/.test(rel)) return "kiro";
  if (/claude_desktop_config\.json$/.test(rel)) return "claude-desktop";
  if (/mcp_config\.json$/.test(rel)) return "windsurf";
  if (/opencode\.jsonc?$/.test(rel)) return "opencode";
  if (/\.codex\/config\.toml$/.test(rel)) return "codex";
  return "mcp";
}
/** Directory an agent client treats as the project for this config file. */
function projectDirOf(rel) {
  const d = posixDir(rel);
  if (/(^|\/)\.(claude|cursor|vscode|roo|amazonq|gemini|codex)$/.test(d)) return posixDir(d);
  if (/(^|\/)\.kiro\/settings$/.test(d)) return posixDir(posixDir(d));
  if (/(^|\/)\.claude-plugin$/.test(d)) return posixDir(d);
  if (/(^|\/)hooks$/.test(d) && rel.endsWith("hooks/hooks.json")) return posixDir(d);
  return d;
}

/**
 * Scan `root`. Options: { config (object), configPath, noConfig, exclude: [globs] }.
 * Returns { tool, target, configFile, summary, findings, inventory, warnings, truncated }.
 */
export function scan(root, opts = {}) {
  const absRoot = path.resolve(root);
  let st;
  try { st = fs.statSync(absRoot); } catch { throw new Error(`path not found: ${root}`); }
  if (!st.isDirectory()) throw new Error(`not a directory: ${root}`);
  const loaded = opts.config ? { config: normalizeConfig(opts.config, []), configFile: null, warnings: [] } : loadConfig(absRoot, opts);
  const { config } = loaded;
  const warnings = [...loaded.warnings];
  const d = discover(absRoot, { exclude: [...config.exclude, ...(opts.exclude || [])] });

  const findings = [];
  const push = (xs) => { for (const x of xs) findings.push(x); };
  const claudeServers = new Map(); // project dir -> [server]
  const clientConfigs = []; // { file, client, servers, allAuto }
  const settingsByDir = new Map(); // project dir -> [settings profile]
  const hooksInventory = [];
  const grants = [];
  const runs = [];
  const workflows = [];
  const serverInventory = [];
  const withLegs = (s) => {
    const launchText = `${s.command || ""} ${(s.args || []).join(" ")} ${s.url || ""}`;
    return { ...s, ...serverLegs(s.name, launchText, config.mcpCapabilities) };
  };
  const addServers = (file, client, servers, text, dir) => {
    const list = [];
    for (const raw of servers) {
      const s = withLegs(raw);
      const r = checkServer(s, file, text, makeFinding);
      push(r.findings);
      list.push(s);
      serverInventory.push({
        name: s.name, file: file.rel, client, transport: s.transport, disabled: s.disabled,
        launch: r.launch ? { kind: r.launch.kind, package: r.launch.pkg, pinned: r.launch.pinned } : null,
        url: s.url ? (() => { try { return new URL(s.url.replace(/\$\{[^}]+\}/g, "x")).origin; } catch { return "unparsable"; } })() : null,
        legs: s.legs, classification: s.note,
      });
    }
    const active = list.filter((s) => !s.disabled);
    if (client === "claude") claudeServers.set(dir, [...(claudeServers.get(dir) || []), ...active]);
    else if (active.length) clientConfigs.push({ file: file.rel, client, servers: active });
  };
  const parseConfig = (f) => {
    try {
      if (f.rel.endsWith(".toml")) {
        const r = parseTomlSubset(f.text);
        for (const s of r.skipped) warnings.push(`${f.rel}:${s.line}: ${s.reason}; that line was not checked`);
        return r.value;
      }
      return parseJsonc(f.text);
    } catch (e) {
      findings.push(makeFinding("ASK901", { file: f.rel, line: 1, message: `${f.rel} could not be parsed (${clip(e.message, 80)}), so it was not checked.`, evidence: "parse error" }));
      return null;
    }
  };
  const configSecrets = (f, json) => {
    const seenLines = new Set(findings.filter((x) => x.ruleId === "ASK105" && x.file === f.rel).map((x) => x.line));
    for (const s of findConfigSecrets(json)) {
      const line = lineOf(f.text, s.value);
      if (seenLines.has(line)) continue;
      findings.push(makeFinding("ASK105", { file: f.rel, line, message: `${s.keyPath} holds a literal value that looks like a credential (${s.value.slice(0, 3)}…, ${s.value.length} chars, redacted).`, evidence: `${s.keyPath} (redacted)` }));
    }
  };

  for (const f of d.files) {
    if (f.text === null || f.text === undefined) continue;
    switch (f.kind) {
      case "instructions":
      case "agent-def":
        push(checkText(f, makeFinding));
        break;
      case "skill":
      case "command": {
        push(checkText(f, makeFinding));
        const g = checkSkillGrant(f, makeFinding);
        push(g.findings);
        if (g.grant) grants.push(g.grant);
        break;
      }
      case "skill-script":
        push(checkText(f, makeFinding, { hidden: false, phrases: false }));
        break;
      case "mcp":
      case "plugin":
      case "gemini-settings":
      case "vscode-settings":
      case "settings":
      case "hooks": {
        push(checkText(f, makeFinding, { hidden: false, phrases: false, remoteExec: false }));
        const json = parseConfig(f);
        if (!json || typeof json !== "object") break;
        configSecrets(f, json);
        const dir = projectDirOf(f.rel);
        if (f.kind === "mcp" || f.kind === "plugin" || f.kind === "gemini-settings" || f.kind === "vscode-settings") {
          const client = f.kind === "plugin" ? "claude" : f.kind === "gemini-settings" ? "gemini" : f.kind === "vscode-settings" ? "vscode" : mcpClient(f.rel);
          addServers(f, client, normalizeServers(json, client), f.text, dir);
        }
        if (f.kind === "vscode-settings") push(checkVscodeSettings(f, json, makeFinding));
        if (f.rel.endsWith(".toml")) {
          const cf = checkCodexConfig(f, json, makeFinding);
          push(cf);
          const cc = clientConfigs.find((c) => c.file === f.rel);
          if (cc && json.approval_policy === "never") cc.allAuto = true;
        }
        if (f.kind === "settings") {
          const r = checkClaudeSettings(f, json, makeFinding);
          push(r.findings);
          settingsByDir.set(dir, [...(settingsByDir.get(dir) || []), r.profile]);
        }
        if (f.kind === "settings" || f.kind === "hooks" || f.kind === "plugin") {
          const hooks = collectHooks(json);
          if (hooks.length) {
            const r = checkHooks(hooks, f, makeFinding, {
              root: absRoot, projectDir: path.join(absRoot, dir),
              pluginRoot: f.kind === "settings" ? null : path.join(absRoot, dir),
            });
            push(r.findings);
            hooksInventory.push(...r.inventory);
          }
        }
        break;
      }
      case "automation": {
        const r = checkAutomation(f, makeFinding);
        push(r.findings);
        runs.push(...r.runs);
        if (/\.github\/workflows\//.test(f.rel)) {
          const w = analyzeWorkflow(f);
          if (w) {
            workflows.push(w);
            push(workflowFindings(w, makeFinding));
          }
        }
        break;
      }
      default:
        break;
    }
  }

  // ---- secret files ---------------------------------------------------------------------------------------------------
  const agentPresent = d.files.some((f) => f.kind !== "automation") || runs.length > 0 || workflows.length > 0;
  for (const s of d.secretFiles) {
    if (s.tracked) findings.push(makeFinding("ASK206", { file: s.rel, line: null, message: `${s.rel} is tracked in git (judged by its name; the file was not opened).`, evidence: s.rel }));
  }
  const projectDirs = new Set([...settingsByDir.keys(), ...claudeServers.keys()]);
  if (agentPresent) projectDirs.add(".");
  const ownerDir = (rel) => [...projectDirs].filter((dd) => isUnder(rel, dd)).sort((a, b) => b.length - a.length)[0] || ".";
  const readable = new Map(); // dir -> [rel]
  for (const s of d.secretFiles) {
    const dir = ownerDir(s.rel);
    const deny = (settingsByDir.get(dir) || []).flatMap((p) => p.deny);
    if (readDenied(relTo(s.rel, dir), deny)) continue;
    readable.set(dir, [...(readable.get(dir) || []), s.rel]);
  }
  if (agentPresent) {
    for (const [dir, rels] of readable) {
      const settingsFile = (settingsByDir.get(dir) || [])[0]?.file;
      findings.push(makeFinding("ASK204", {
        file: settingsFile || rels[0], line: settingsFile ? 1 : null,
        message: `${rels.length} secret-named file(s) can be read by the agent in ${dir === "." ? "the repository" : dir} without a deny rule: ${rels.slice(0, 8).join(", ")}${rels.length > 8 ? ` and ${rels.length - 8} more` : ""}. (Judged by name only; Claude Code deny rules were checked, other agents' ignore files were not.)`,
        evidence: rels.slice(0, 8).join(","),
      }));
    }
  }

  // ---- self-modification (ASK207) -----------------------------------------------------------------------------------
  // Files that run automatically or steer the agent: agent settings, hook configs and hook scripts, MCP configs, CI.
  const autoRun = new Set([
    ...d.files.filter((f) => AUTO_RUN_KINDS.has(f.kind) || (f.kind === "automation" && /(^|\/)\.github\/workflows\//.test(f.rel))).map((f) => f.rel),
    ...hooksInventory.map((h) => h.script).filter(Boolean),
  ]);
  for (const [dir, settings] of settingsByDir) {
    // Nested projects count too: a session started here can rewrite the settings and hooks a session there will load.
    const files = [...autoRun].filter((rel) => isUnder(rel, dir)).map((rel) => relTo(rel, dir)).sort();
    if (files.length) push(selfEditFindings(settings, files, makeFinding));
  }

  // ---- Rule of Two ----------------------------------------------------------------------------------------------------
  const profiles = [];
  for (const dir of projectDirs) {
    const settings = settingsByDir.get(dir) || [];
    const servers = claudeServers.get(dir) || [];
    if (!settings.length && !servers.length) continue;
    profiles.push(claudeProjectProfile({ dir, settings, servers, readableSecrets: readable.get(dir) || [] }));
  }
  for (const g of grants) {
    const dir = ownerDir(g.file);
    const base = profiles.find((p) => p.id === `claude:${dir}`);
    const legs = base ? structuredClone(base.legs) : { untrusted: [], private: [], act: [] };
    legsFromRules(legs, g.rules, `${g.name}: `);
    if (verdict(legs) === "violated" && base?.verdict !== "violated") profiles.push({ id: `skill:${g.file}`, label: `skill or command ${g.name}`, client: "claude", file: g.file, legs, verdict: "violated", unclassified: [] });
  }
  for (const c of clientConfigs) profiles.push(clientProfile({ id: `${c.client}:${c.file}`, label: `${c.client} servers in ${c.file}`, client: c.client, file: c.file, servers: c.servers, allAuto: !!c.allAuto }));
  for (const r of runs.filter((x) => !x.bypass)) profiles.push(headlessProfile(r, claudeServers.get(".") || []));
  for (const w of workflows) profiles.push(workflowProfile(w));
  for (const p of profiles) {
    if (p.verdict === "violated") findings.push(makeFinding("ASK501", { file: p.file, line: p.line ?? 1, message: `${p.label}: all three legs act without approval. ${legSummary(p.legs)}`, evidence: p.id }));
    else if (p.verdict === "approval") findings.push(makeFinding("ASK502", { file: p.file, line: p.line ?? 1, message: `${p.label}: all three legs are reachable; approval prompts are the only barrier. ${legSummary(p.legs)}`, evidence: p.id }));
  }

  // ---- suppressions, order, de-duplication ---------------------------------------------------------------------------
  const seen = new Set();
  const unique = [];
  for (const f of findings) {
    const key = `${f.ruleId}|${f.file}|${f.line}|${f.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const ig = config.ignore.find((i) => (!i.rule || i.rule === f.ruleId) && (!i.path || (f.file && globMatch(i.path, f.file))));
    if (ig) f.suppressed = { reason: ig.reason };
    unique.push(f);
  }
  unique.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || String(a.file).localeCompare(String(b.file)) || (a.line ?? 0) - (b.line ?? 0) || a.ruleId.localeCompare(b.ruleId));
  const summary = Object.fromEntries(SEVERITIES.map((s) => [s, unique.filter((f) => f.severity === s && !f.suppressed).length]));
  summary.suppressed = unique.filter((f) => f.suppressed).length;

  const byKind = {};
  for (const f of d.files) byKind[f.kind] = (byKind[f.kind] || 0) + 1;
  return {
    tool: { name: "agent-security-kit", version: VERSION },
    kind: "scan",
    target: path.basename(absRoot),
    configFile: loaded.configFile,
    failOn: config.failOn,
    summary,
    findings: unique,
    inventory: {
      files: d.files.filter((f) => f.kind !== "automation").map((f) => ({ path: f.rel, kind: f.kind })),
      filesByKind: byKind,
      mcpServers: serverInventory,
      hooks: hooksInventory,
      secretFiles: d.secretFiles.map((s) => ({ path: s.rel, tracked: s.tracked })),
      headlessRuns: runs.map((r) => ({ location: r.label, bypass: r.bypass, tools: r.tools.map((t) => t.rule) })),
      workflows: workflows.map((w) => ({ file: w.file, agent: w.agent, triggers: w.triggers, secrets: w.secrets, write: w.write })),
      profiles: profiles.map((p) => ({ id: p.id, label: p.label, verdict: p.verdict, legs: p.legs, unclassifiedServers: p.unclassified })),
    },
    warnings,
    truncated: d.truncated,
  };
}
