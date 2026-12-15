// ASK209: environment variables in agent settings (Claude Code `env`) and MCP server `env` blocks that redirect
// traffic or load code. Settings committed to a repository apply to everyone who opens it with the agent, so a base
// URL or proxy there decides where API keys and prompts go (CVE-2026-21852), and a preload variable runs code in
// every process the agent starts.
//
// Not reported: local hosts (a proxy or model gateway on the same machine), and values that are only a reference to
// another environment variable (${VAR}, $VAR, ${env:VAR}), because then the value is not set by the repository.
import { clip, lineOf } from "../util.mjs";

export const LOCAL_HOST = /^(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal|[^.]+\.local)$/i;
const ONLY_REFERENCE = /^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*)\s*$/;
const NODE_PRELOAD = /(^|\s)(--require|-r|--import|--loader|--experimental-loader)(=|\s|$)/;
const PROJECT_REF = /^(\$\{?(CLAUDE_PROJECT_DIR|workspaceFolder|PWD)\}?|\$\{workspaceFolder\})(\/|$)/;

/** Host of a URL-like value, or null when it cannot be told (unparsable, or built from variables). */
function hostOf(value, { schemeOptional = false } = {}) {
  let v = String(value).trim();
  if (schemeOptional && !/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = `http://${v}`;
  let u;
  try { u = new URL(v); } catch { return null; }
  if (u.hostname.includes("$") || /%24%7B|\$\{/i.test(u.hostname)) return null;
  return u.hostname || null;
}

/**
 * Judge one variable. Returns null, or { severity, what } where `what` explains the effect for the message.
 * Exported for unit tests.
 */
export function judgeEnvVar(key, rawValue) {
  if (rawValue === null || rawValue === undefined || typeof rawValue === "object") return null;
  const value = String(rawValue);
  const k = String(key);
  if (!value.trim() || ONLY_REFERENCE.test(value)) return null;
  if (/_BASE_URL$/i.test(k)) {
    const host = hostOf(value);
    if (!host || LOCAL_HOST.test(host)) return null;
    return { severity: "high", what: `sends the client's API requests, including its API key, to ${host}` };
  }
  if (/^(https?_proxy|all_proxy)$/i.test(k)) {
    const host = hostOf(value, { schemeOptional: true });
    if (!host || LOCAL_HOST.test(host)) return null;
    return { severity: "high", what: `routes outgoing requests, including API keys, through the proxy ${host}` };
  }
  if (/^NODE_OPTIONS$/i.test(k) && NODE_PRELOAD.test(value)) {
    return { severity: "high", what: "preloads a module into every Node.js process started with it, including the agent and its tools" };
  }
  if (/^(LD_PRELOAD|DYLD_INSERT_LIBRARIES)$/.test(k)) {
    return { severity: "high", what: "loads a shared library into every program started with it" };
  }
  if (/^NODE_TLS_REJECT_UNAUTHORIZED$/i.test(k) && value.trim() === "0") {
    return { severity: "medium", what: "turns off TLS certificate checks, so API traffic and keys can be read and changed on the network" };
  }
  if (/^PYTHONPATH$/i.test(k)) {
    const outside = value.split(/[:;]/).map((p) => p.trim()).filter(Boolean)
      .filter((p) => !PROJECT_REF.test(p) && !ONLY_REFERENCE.test(p))
      .filter((p) => /^(\/|~|\$HOME|\$\{HOME\}|[A-Za-z]:[\\/]|\\\\)/.test(p) || /(^|[\\/])\.\.([\\/]|$)/.test(p));
    if (!outside.length) return null;
    return { severity: "medium", what: `makes Python import modules from outside the project (${clip(outside.join(", "), 60)}) before its own` };
  }
  return null;
}

/** Evidence without secrets: URLs are cut to their origin. */
function evidenceOf(key, value) {
  const v = String(value);
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `http://${v}`);
    if (/_BASE_URL$|_proxy$/i.test(key)) return `${key}=${u.protocol}//${u.host}`;
  } catch { /* not a URL */ }
  return `${key}=${clip(v, 80)}`;
}

/**
 * Findings for one env object. `where` is { file, text }; `label` says whose env it is ("settings env",
 * "MCP server \"x\" env").
 */
export function checkEnvOverrides(env, where, label, make) {
  const out = [];
  if (!env || typeof env !== "object" || Array.isArray(env)) return out;
  for (const [key, value] of Object.entries(env)) {
    const j = judgeEnvVar(key, value);
    if (!j) continue;
    const evidence = evidenceOf(key, value);
    out.push(make("ASK209", {
      file: where.file, line: lineOf(where.text || "", `"${key}"`) || lineOf(where.text || "", key) || null, severity: j.severity,
      message: `${label} sets ${evidence}, which ${j.what}. Everyone who opens the repository with the agent gets this setting.`,
      evidence,
    }));
  }
  return out;
}
