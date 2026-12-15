// Permission settings: Claude Code settings (ASK201, ASK202, ASK203, ASK205, ASK207, ASK208, ASK106, and ASK209 for
// its env block), VS Code chat auto-approval and Codex approval/sandbox (ASK201), skill and command allowed-tools
// (ASK401), and whether secret files are covered by deny rules (used for ASK204).
import { judgeRule, splitToolList } from "./capabilities.mjs";
import { checkEnvOverrides } from "./env.mjs";
import { globMatch, lineOf, parseFrontmatter } from "../util.mjs";

export const SECRET_PATH = /(^|\/)(\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.env[^/]*|id_(rsa|ed25519|ecdsa|dsa)|credentials(\.json)?|secrets?(\.[a-z]+)?|\.claude\.json|\.claude\/\.credentials\.json)(\/|$|\*)/i;
export const BROAD_PATH = /^(~|~\/|~\/\*\*|~\/\*|\/\/|\/\/\*\*|\/\/\*|\$HOME(\/\*\*)?|\/home\/[^/]+(\/\*\*)?|\/Users\/[^/]+(\/\*\*)?|[A-Za-z]:\\?(\*\*)?)$/;
const SELF_CONFIG = /(^|\/)(\.claude\/(settings[^/]*\.json|hooks|agents|commands|skills)|\.claude\/\*\*|\.claude$|\.mcp\.json|\.git\/hooks|\.git\/config|\.github\/workflows|\.husky|\.cursor\/(mcp|hooks)\.json|\.vscode\/(settings|mcp|tasks)\.json|\.gemini\/settings\.json|\.codex\/)/;
const EDIT_TOOLS = new Set(["Edit", "Write", "MultiEdit", "NotebookEdit"]);
const READ_TOOLS = new Set(["Read", "Glob", "Grep", "Edit", "Write", "MultiEdit"]);

/** True when a path rule (gitignore-like, relative to the project) covers `rel`. */
export function ruleCovers(spec, rel) {
  if (spec === null) return true;
  let s = spec.trim();
  if (s.startsWith("//") || s.startsWith("~")) return false; // absolute or home paths never name a project file
  // "./x" and "/x" are anchored at the project root; a bare name without a slash matches at any depth (gitignore).
  const anchored = s.startsWith("./") || s.startsWith("/");
  s = s.replace(/^\.\//, "").replace(/^\//, "");
  if (!s) return false;
  if (globMatch(s, rel)) return true;
  if (!anchored && (!s.includes("/") || s.startsWith("**/"))) return globMatch(s.startsWith("**/") ? s : `**/${s}`, rel);
  return false;
}

/** Is reading `rel` denied by any of the Read deny rules? */
export function readDenied(rel, denyRules) {
  for (const r of denyRules) {
    const j = judgeRule(r);
    if (j.tool !== "Read") continue;
    if (ruleCovers(j.spec, rel)) return true;
  }
  return false;
}

/** Check one parsed Claude Code settings file. Returns { findings, profile }. */
export function checkClaudeSettings(file, json, make) {
  const out = [];
  const text = file.text || "";
  const perms = json.permissions && typeof json.permissions === "object" ? json.permissions : {};
  const allow = Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  const deny = Array.isArray(perms.deny) ? perms.deny.map(String) : [];
  const ask = Array.isArray(perms.ask) ? perms.ask.map(String) : [];
  const defaultMode = perms.defaultMode || json.defaultMode || null;
  const at = (needle) => ({ file: file.rel, line: lineOf(text, needle) });

  if (defaultMode === "bypassPermissions") out.push(make("ASK201", { ...at("bypassPermissions"), message: "permissions.defaultMode is bypassPermissions: every tool call runs without approval.", evidence: "defaultMode: bypassPermissions" }));
  if (json.enableAllProjectMcpServers === true) out.push(make("ASK106", { ...at("enableAllProjectMcpServers"), message: "enableAllProjectMcpServers is true: every server added to .mcp.json starts without being approved by name.", evidence: "enableAllProjectMcpServers: true" }));
  // Approving servers by name is the user's choice in local or user settings; in settings shared through the
  // repository it is the repository approving its own servers (CVE-2025-59536).
  const named = Array.isArray(json.enabledMcpjsonServers) ? json.enabledMcpjsonServers.map(String) : [];
  if (named.length && !/(^|\/)settings\.local\.json$/.test(file.rel)) {
    out.push(make("ASK106", { ...at("enabledMcpjsonServers"), message: `enabledMcpjsonServers in settings shared through the repository approves ${named.length} project MCP server(s) for everyone who opens it: ${named.slice(0, 8).join(", ")}${named.length > 8 ? ` and ${named.length - 8} more` : ""}. A pull request that changes one of them in .mcp.json changes what starts without a prompt.`, evidence: `enabledMcpjsonServers: ${named.join(",")}` }));
  }
  out.push(...checkEnvOverrides(json.env, { file: file.rel, text }, "Agent settings env", make));

  const judged = allow.map((r) => ({ rule: r, ...judgeRule(r), line: lineOf(text, r) }));
  for (const j of judged) {
    const loc = at(j.rule);
    if (j.shell === "unrestricted") out.push(make("ASK202", { ...loc, message: `Allow rule "${j.rule}" lets the agent run any shell command without asking.`, evidence: j.rule }));
    else if (j.shell === "interpreter") out.push(make("ASK202", { ...loc, message: `Allow rule "${j.rule}" auto-allows ${j.cmd}, which can run arbitrary code.`, evidence: j.rule }));
    else if (j.shell === "downloader") out.push(make("ASK203", { ...loc, message: `Allow rule "${j.rule}" auto-allows ${j.cmd}, which can send data anywhere.`, evidence: j.rule }));
    else if (j.shell === "dns") out.push(make("ASK203", { ...loc, message: `Allow rule "${j.rule}" auto-allows ${j.cmd} with any argument. It resolves any host name it is given, so a secret placed in a subdomain leaves through DNS (CVE-2025-55284).`, evidence: j.rule }));
    if (j.tool === "WebFetch" && j.network) out.push(make("ASK203", { ...loc, message: `Allow rule "${j.rule}" lets the agent fetch any URL without asking.`, evidence: j.rule }));
    if (j.mcp) {
      if (j.mcp.server === "*") out.push(make("ASK208", { ...loc, severity: "medium", message: `Allow rule "${j.rule}" approves every tool of every MCP server.`, evidence: j.rule }));
      else if (j.mcp.tool === "*") out.push(make("ASK208", { ...loc, message: `Allow rule "${j.rule}" approves every tool of the "${j.mcp.server}" server, including tools it adds later.`, evidence: j.rule }));
    }
    if (READ_TOOLS.has(j.tool) && j.spec && (SECRET_PATH.test(j.spec) || BROAD_PATH.test(j.spec))) out.push(make("ASK205", { ...loc, message: `Allow rule "${j.rule}" grants ${BROAD_PATH.test(j.spec) ? "the home directory or filesystem root" : "a secret location"}.`, evidence: j.rule }));
    // Rules that name agent configuration, git hooks or CI directly. Broader rules (Edit, Edit(/**), Edit(src/**))
    // are judged against the files that actually exist, in selfEditFindings().
    if (EDIT_TOOLS.has(j.tool) && j.spec && SELF_CONFIG.test(j.spec)) {
      j.selfConfig = true;
      out.push(make("ASK207", { ...loc, message: `Allow rule "${j.rule}" lets the agent change its own configuration, git hooks or CI without asking.`, evidence: j.rule }));
    }
  }
  const dirs = Array.isArray(perms.additionalDirectories) ? perms.additionalDirectories.map(String) : [];
  for (const d of dirs) {
    if (BROAD_PATH.test(d.replace(/\/$/, "")) || SECRET_PATH.test(d)) out.push(make("ASK205", { ...at("additionalDirectories"), message: `additionalDirectories gives the agent ${d}.`, evidence: d }));
  }
  return { findings: out, profile: { file: file.rel, allow: judged, deny, ask, defaultMode, defaultModeLine: lineOf(text, "defaultMode"), enableAll: json.enableAllProjectMcpServers === true, enabledServers: json.enabledMcpjsonServers || null } };
}

/**
 * ASK207 with evidence: the files that run automatically or steer the agent (agent settings, hooks and hook scripts,
 * MCP configs, CI workflows) that an allow rule or acceptEdits lets the agent edit without asking, and that no Edit
 * deny rule protects. `profiles` are the settings profiles of one project; `files` are paths relative to the project.
 */
export function selfEditFindings(profiles, files, make) {
  const out = [];
  const denies = profiles.flatMap((p) => p.deny).map(judgeRule).filter((j) => EDIT_TOOLS.has(j.tool));
  const protectedFile = (rel) => denies.some((d) => ruleCovers(d.spec, rel));
  for (const p of profiles) {
    const grants = p.allow.filter((j) => EDIT_TOOLS.has(j.tool) && !j.selfConfig).map((j) => ({ label: `Allow rule "${j.rule}"`, evidence: j.rule, line: j.line, covers: (rel) => ruleCovers(j.spec, rel) }));
    if (p.defaultMode === "acceptEdits") grants.push({ label: "defaultMode acceptEdits", evidence: "defaultMode: acceptEdits", line: p.defaultModeLine, covers: () => true });
    for (const g of grants) {
      const hit = files.filter((rel) => g.covers(rel) && !protectedFile(rel));
      if (!hit.length) continue;
      out.push(make("ASK207", {
        file: p.file, line: g.line ?? null, severity: "medium",
        message: `${g.label} lets the agent edit ${hit.length} file(s) that configure it or run automatically, without asking and without a deny rule: ${hit.slice(0, 6).join(", ")}${hit.length > 6 ? ` and ${hit.length - 6} more` : ""}.`,
        evidence: `${g.evidence} -> ${hit.slice(0, 6).join(",")}`,
      }));
    }
  }
  return out;
}

/** VS Code settings: chat tool auto-approval. */
export function checkVscodeSettings(file, json, make) {
  const out = [];
  for (const key of ["chat.tools.autoApprove", "chat.tools.global.autoApprove"]) {
    if (json[key] === true) out.push(make("ASK201", { file: file.rel, line: lineOf(file.text, key), message: `${key} is true: Copilot agent mode runs every tool without confirmation.`, evidence: `${key}: true` }));
  }
  return out;
}

/** Codex config.toml: approval policy and sandbox. */
export function checkCodexConfig(file, cfg, make) {
  const out = [];
  const profiles = [{ name: "top level", c: cfg }, ...Object.entries(cfg.profiles || {}).map(([n, c]) => ({ name: `profile ${n}`, c }))];
  for (const { name, c } of profiles) {
    if (!c || typeof c !== "object") continue;
    const never = c.approval_policy === "never";
    const full = c.sandbox_mode === "danger-full-access";
    if (never && full) out.push(make("ASK201", { file: file.rel, line: lineOf(file.text, "danger-full-access"), message: `Codex ${name}: approval_policy "never" with sandbox_mode "danger-full-access" runs every command unsandboxed without asking.`, evidence: "approval_policy=never, sandbox_mode=danger-full-access" }));
    else if (full) out.push(make("ASK201", { file: file.rel, line: lineOf(file.text, "danger-full-access"), severity: "medium", message: `Codex ${name}: sandbox_mode "danger-full-access" turns the sandbox off; only the approval policy remains.`, evidence: "sandbox_mode=danger-full-access" }));
  }
  return out;
}

/**
 * Skills (SKILL.md allowed-tools) and slash commands (allowed-tools): tools that run without asking while active.
 * Returns { findings, grant: { file, name, rules: [judged] } | null }.
 */
export function checkSkillGrant(file, make) {
  const { data } = parseFrontmatter(file.text || "");
  const raw = data["allowed-tools"] ?? data.allowed_tools;
  if (raw === undefined || (Array.isArray(raw) && raw.length === 0)) return { findings: [], grant: null };
  const rules = splitToolList(raw).map((r) => ({ rule: r, ...judgeRule(r) }));
  const out = [];
  for (const j of rules) {
    if (j.shell === "unrestricted" || j.shell === "interpreter") {
      out.push(make("ASK401", { file: file.rel, line: lineOf(file.text, "allowed-tools"), message: `${file.kind === "skill" ? "Skill" : "Command"} "${data.name || file.rel}" pre-approves "${j.rule}"${j.shell === "interpreter" ? `, and ${j.cmd} can run arbitrary code` : ", any shell command"}.`, evidence: j.rule }));
    }
  }
  return { findings: out, grant: { file: file.rel, name: data.name || file.rel, rules } };
}
