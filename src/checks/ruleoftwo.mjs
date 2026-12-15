// Meta's Agents Rule of Two, applied to each agent configuration found in the repository.
// A profile lists, per leg, the sources that give the agent that leg and whether they act without approval:
//   legs: { untrusted: [{ source, auto }], private: [...], act: [...] }
// Verdict: "violated" when every leg has an automatic source (ASK501), "approval" when every leg is reachable but
// at least one only through a per-call approval (ASK502), otherwise "ok".
import { LEGS } from "./capabilities.mjs";

export function emptyLegs() {
  return { untrusted: [], private: [], act: [] };
}
export function addLeg(legs, leg, source, auto) {
  if (!legs[leg].some((x) => x.source === source && x.auto === auto)) legs[leg].push({ source, auto: !!auto });
}
export function verdict(legs) {
  if (LEGS.every((l) => legs[l].some((x) => x.auto))) return "violated";
  if (LEGS.every((l) => legs[l].length > 0)) return "approval";
  return "ok";
}

/** Legs that judged permission rules (Claude Code style) give, all automatic. */
export function legsFromRules(legs, judged, prefix = "") {
  for (const j of judged) {
    const name = `${prefix}${j.rule}`;
    if (j.tool === "WebFetch" || j.tool === "WebSearch") addLeg(legs, "untrusted", name, true);
    if (j.tool === "WebFetch" && j.network) addLeg(legs, "act", `${name} (a URL can carry data out)`, true);
    if (j.shell === "unrestricted" || j.shell === "interpreter") {
      addLeg(legs, "private", `${name} (environment variables, files outside the project)`, true);
      addLeg(legs, "act", name, true);
      addLeg(legs, "untrusted", `${name} (can download content)`, true);
    }
    if (j.shell === "downloader") {
      addLeg(legs, "untrusted", name, true);
      addLeg(legs, "act", name, true);
    }
    if (j.shell === "dns") addLeg(legs, "act", `${name} (a host name can carry data out through DNS)`, true);
  }
}

/** True when an allow rule list auto-approves tools of MCP server `name`. */
export function serverAutoAllowed(name, judged) {
  return judged.some((j) => j.mcp && (j.mcp.server === "*" || j.mcp.server === name));
}

/**
 * Claude Code project profile.
 * input: { dir, settings: [profile from checkClaudeSettings], servers: [{ name, legs, known }], readableSecrets: [rel] }
 */
export function claudeProjectProfile({ dir, settings, servers, readableSecrets }) {
  const legs = emptyLegs();
  const bypass = settings.some((s) => s.defaultMode === "bypassPermissions");
  const judged = settings.flatMap((s) => s.allow);
  if (bypass) {
    addLeg(legs, "untrusted", "bypassPermissions: WebFetch, WebSearch", true);
    addLeg(legs, "private", "bypassPermissions: Read, Bash", true);
    addLeg(legs, "act", "bypassPermissions: Bash, WebFetch", true);
  }
  legsFromRules(legs, judged);
  for (const s of servers) {
    const auto = bypass || serverAutoAllowed(s.name, judged);
    for (const l of s.legs) addLeg(legs, l, `MCP ${s.name}`, auto);
  }
  if (readableSecrets.length) addLeg(legs, "private", `reads ${readableSecrets.length} secret file(s) in the workspace without asking`, true);
  return {
    id: `claude:${dir}`, label: `Claude Code project ${dir === "." ? "(repository root)" : dir}`, client: "claude",
    file: settings[0]?.file || null, legs, verdict: verdict(legs), unclassified: servers.filter((s) => !s.known).map((s) => s.name),
  };
}

/** Profile for a client whose servers are configured in one file (Cursor, VS Code, Gemini, Codex, ...). */
export function clientProfile({ id, label, client, file, servers, allAuto = false }) {
  const legs = emptyLegs();
  for (const s of servers) {
    const auto = allAuto || s.trust || (Array.isArray(s.autoApprove) && s.autoApprove.length > 0);
    for (const l of s.legs) addLeg(legs, l, `MCP ${s.name}${auto && !allAuto ? " (auto-approved)" : ""}`, auto);
  }
  return { id, label, client, file, legs, verdict: verdict(legs), unclassified: servers.filter((s) => !s.known).map((s) => s.name) };
}

/** Headless run (claude -p with --allowedTools, Agent SDK allowedTools). Bypass runs are reported by ASK201. */
export function headlessProfile(run, servers = []) {
  const legs = emptyLegs();
  legsFromRules(legs, run.tools);
  for (const s of servers) {
    const auto = serverAutoAllowed(s.name, run.tools);
    if (auto) for (const l of s.legs) addLeg(legs, l, `MCP ${s.name}`, true);
  }
  // Every Claude Code session can read files in its working directory without asking.
  if (run.tools.some((j) => ["Read", "Grep", "Glob"].includes(j.tool))) addLeg(legs, "private", "Read (workspace files)", true);
  return { id: `run:${run.label}`, label: `headless run ${run.label}`, client: "headless", file: run.file, line: run.line, legs, verdict: verdict(legs), unclassified: [] };
}

/** GitHub Actions workflow with an agent step. */
export function workflowProfile(w) {
  const legs = emptyLegs();
  for (const t of w.untrusted) addLeg(legs, "untrusted", `trigger ${t} (text written by anyone who can open an issue, comment or pull request)`, true);
  for (const i of w.injections || []) for (const e of [...i.direct, ...i.viaEnv.flatMap((v) => v.exprs)]) addLeg(legs, "untrusted", `${e} in the agent's prompt`, true);
  for (const o of w.openTo || []) addLeg(legs, "untrusted", `${o.input} (any GitHub user can trigger the agent)`, true);
  for (const s of w.secrets) addLeg(legs, "private", `secret ${s}`, true);
  for (const p of w.write) addLeg(legs, "act", `GITHUB_TOKEN ${p}`, true);
  if (w.githubMcp) addLeg(legs, "act", "enable-github-mcp: true (GitHub tools with the workflow token)", true);
  return { id: `workflow:${w.file}`, label: w.label, client: "github-actions", file: w.file, line: w.line, legs, verdict: verdict(legs), unclassified: [] };
}

/** One-line summary of a profile's legs for messages. */
export function legSummary(legs) {
  return LEGS.map((l) => {
    const xs = legs[l];
    if (!xs.length) return `${l}: none`;
    return `${l}: ${xs.slice(0, 3).map((x) => `${x.source}${x.auto ? "" : " [asks]"}`).join("; ")}${xs.length > 3 ? `; +${xs.length - 3} more` : ""}`;
  }).join(" | ");
}
