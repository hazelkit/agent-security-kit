// MCP servers: read them from the configuration formats of the common agent clients, then judge how each one is
// started (ASK101 unpinned, ASK104 git/URL source, ASK006 download-and-execute, ASK107 container host access,
// ASK108 filesystem root) and reached (ASK102 plain HTTP, ASK103 remote), plus auto-approval (ASK106), literal
// secrets in URLs (ASK105) and environment overrides in the server's env (ASK209).
import { shellSplit, clip, lineOf, redact } from "../util.mjs";
import { findRemoteExec } from "./text.mjs";
import { checkEnvOverrides, LOCAL_HOST } from "./env.mjs";

/** Normalise the servers in one parsed config. `client` names the format (claude, cursor, vscode, codex, ...). */
export function normalizeServers(json, client) {
  if (!json || typeof json !== "object") return [];
  let map = null;
  let style = "mcpServers";
  if (json.mcpServers && typeof json.mcpServers === "object") map = json.mcpServers;
  else if (json.servers && typeof json.servers === "object") { map = json.servers; style = "vscode"; }
  else if (json.mcp?.servers && typeof json.mcp.servers === "object") { map = json.mcp.servers; style = "vscode"; }
  else if (json["mcp.servers"] && typeof json["mcp.servers"] === "object") { map = json["mcp.servers"]; style = "vscode"; }
  else if (json.mcp && typeof json.mcp === "object" && client === "opencode") { map = json.mcp; style = "opencode"; }
  else if (json.mcp_servers && typeof json.mcp_servers === "object") { map = json.mcp_servers; style = "codex"; }
  if (!map || Array.isArray(map)) return [];
  const out = [];
  for (const [name, s] of Object.entries(map)) {
    if (!s || typeof s !== "object") continue;
    let command = s.command ?? null;
    let args = Array.isArray(s.args) ? s.args.map(String) : [];
    if (Array.isArray(command)) { args = command.slice(1).map(String); command = command[0] ?? null; }
    const url = s.url || s.httpUrl || s.serverUrl || null;
    let transport = s.type || s.transport || (url ? "http" : command ? "stdio" : "unknown");
    if (transport === "local") transport = "stdio";
    if (transport === "remote" || transport === "streamable-http" || transport === "streamableHttp") transport = "http";
    let autoApprove = null;
    if (Array.isArray(s.alwaysAllow) && s.alwaysAllow.length) autoApprove = s.alwaysAllow.map(String);
    if (Array.isArray(s.autoApprove) && s.autoApprove.length) autoApprove = s.autoApprove.map(String);
    out.push({
      name, client, style, command: command === null ? null : String(command), args, url, transport,
      env: s.env || s.environment || {}, headers: s.headers || s.http_headers || {}, autoApprove,
      trust: s.trust === true, disabled: s.disabled === true || s.enabled === false,
    });
  }
  return out;
}

const base = (c) => String(c || "").split(/[\\/]/).pop().replace(/\.(cmd|exe|bat|ps1)$/i, "").toLowerCase();
const EXACT_SEMVER = /^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const SHA = /[0-9a-f]{40}$/i;

/** Parse an npm package spec. Returns { kind: "registry"|"git"|"url"|"local", name, version, pinned }. */
export function npmSpec(spec) {
  const s = String(spec);
  if (/^(\.{0,2}\/|~\/|[A-Za-z]:\\)/.test(s) || /^file:/.test(s)) return { kind: "local", name: s, version: null, pinned: true };
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|gist:)/.test(s) || (/^[\w.-]+\/[\w.-]+(#.*)?$/.test(s) && !s.startsWith("@"))) {
    const ref = s.includes("#") ? s.slice(s.lastIndexOf("#") + 1) : "";
    return { kind: "git", name: s, version: ref || null, pinned: SHA.test(ref) };
  }
  if (/^https?:/.test(s)) return { kind: "url", name: s, version: null, pinned: false };
  const m = /^(@[^/@]+\/[^@]+|[^@]+)(?:@(.*))?$/.exec(s);
  if (!m) return { kind: "registry", name: s, version: null, pinned: false };
  const version = m[2] ?? null;
  return { kind: "registry", name: m[1], version, pinned: !!version && EXACT_SEMVER.test(version) };
}

/** Parse a Python package spec for uvx / pipx. */
export function pySpec(spec) {
  const s = String(spec);
  if (/^(\.{0,2}\/|~\/)/.test(s)) return { kind: "local", name: s, version: null, pinned: true };
  if (/^git\+/.test(s)) {
    const at = s.lastIndexOf("@");
    const ref = at > s.indexOf("://") + 3 ? s.slice(at + 1).replace(/#.*$/, "") : "";
    return { kind: "git", name: s, version: ref || null, pinned: SHA.test(ref) };
  }
  if (/^https?:/.test(s)) return { kind: "url", name: s, version: null, pinned: /[#&]sha256=[0-9a-f]{64}/.test(s) };
  const m = /^([A-Za-z0-9._-]+(\[[^\]]*\])?)\s*(==|@|===)\s*([^\s,;]+)$/.exec(s);
  if (m) return { kind: "registry", name: m[1], version: m[4], pinned: m[3] !== "@" || EXACT_SEMVER.test(m[4]) || /^\d+(\.\d+)*$/.test(m[4]) };
  const name = s.replace(/[<>=!~;].*$/, "");
  return { kind: "registry", name, version: null, pinned: false };
}

const DOCKER_VALUE_OPTS = new Set(["-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "--mount", "-w", "--workdir",
  "--entrypoint", "--env-file", "-u", "--user", "--platform", "--label", "-l", "--add-host", "--cap-add", "--cap-drop", "--device", "-h", "--hostname",
  "--memory", "-m", "--cpus", "--pull", "--restart", "--security-opt", "--tmpfs", "--ulimit", "--log-driver", "--log-opt", "--ipc", "--pid", "--userns", "--gpus", "--shm-size", "--runtime"]);
const HOME_OR_ROOT = /^(\/|~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|\/home\/[^/]+\/?|\/Users\/[^/]+\/?|\/root\/?|[A-Za-z]:\\(Users\\[^\\]+\\?)?)$/;

function dockerRun(words) {
  const issues = [];
  let image = null;
  let i = 0;
  const hostAccess = [];
  for (; i < words.length; i++) {
    const w = words[i];
    if (!w.startsWith("-")) { image = w; break; }
    const [opt, inline] = w.includes("=") ? [w.slice(0, w.indexOf("=")), w.slice(w.indexOf("=") + 1)] : [w, null];
    const val = inline ?? (DOCKER_VALUE_OPTS.has(opt) ? words[++i] : null);
    if (opt === "--privileged") hostAccess.push("--privileged");
    if ((opt === "--network" || opt === "--net") && val === "host") hostAccess.push("--network host");
    if (opt === "--pid" && val === "host") hostAccess.push("--pid host");
    if ((opt === "-v" || opt === "--volume") && val) {
      const src = val.split(":")[0];
      if (/docker\.sock/.test(src)) hostAccess.push(`mounts ${src}`);
      else if (HOME_OR_ROOT.test(src)) hostAccess.push(`mounts host ${src}`);
    }
    if (opt === "--mount" && val && /docker\.sock|source=\/(,|$)|src=\/(,|$)/.test(val)) hostAccess.push(`--mount ${val}`);
  }
  let pinned = null;
  let tagNote = "";
  if (image) {
    if (/@sha256:[0-9a-f]{64}$/.test(image)) pinned = true;
    else {
      const lastSeg = image.slice(image.lastIndexOf("/") + 1);
      const tag = lastSeg.includes(":") ? lastSeg.slice(lastSeg.indexOf(":") + 1) : null;
      pinned = false;
      tagNote = !tag || tag === "latest" ? "no tag or :latest" : `tag :${tag} without a digest (tags can be moved)`;
    }
  }
  return { image, pinned, tagNote, hostAccess, rest: image ? words.slice(i + 1) : [], issues };
}

/**
 * Judge a launch command. Returns { kind, runner, pkg, spec, pinned, issues: [{ rule, severity?, message, evidence }] }.
 * `kind`: npm | pypi | docker | git | url | local | shell | unknown.
 */
export function analyzeLaunch(command, args = []) {
  let words = [command, ...args].filter((x) => x !== null && x !== undefined).map(String);
  if (words.length === 1 && /\s/.test(words[0])) words = shellSplit(words[0]);
  return analyzeWords(words, 0);
}

function analyzeWords(words, depth) {
  const res = { kind: "unknown", runner: null, pkg: null, spec: null, pinned: null, issues: [], rest: [] };
  if (!words.length || depth > 4) return res;
  const cmd = base(words[0]);
  const rest = words.slice(1);
  res.runner = cmd;
  if (cmd === "cmd" && /^\/c$/i.test(rest[0] || "")) return analyzeWords(rest.slice(1), depth + 1);
  if (cmd === "sudo" || cmd === "nohup" || cmd === "exec") return analyzeWords(rest.filter((w, i) => !(i === 0 && w.startsWith("-"))), depth + 1);
  if (cmd === "env") {
    let i = 0;
    while (i < rest.length && (rest[i].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(rest[i]))) i++;
    return analyzeWords(rest.slice(i), depth + 1);
  }
  if (["sh", "bash", "zsh", "dash"].includes(cmd) && /^-[a-z]*c$/.test(rest[0] || "")) {
    res.kind = "shell";
    const script = rest[1] || "";
    for (const h of findRemoteExec(script)) res.issues.push({ rule: "ASK006", message: `Server is started by downloading and running a script: "${clip(h.match, 100)}"`, evidence: clip(h.match, 100) });
    const first = script.split(/&&|\|\||;|\|/)[0];
    const inner = analyzeWords(shellSplit(first), depth + 1);
    return { ...inner, issues: [...res.issues, ...inner.issues], kind: inner.kind === "unknown" ? "shell" : inner.kind };
  }
  // npm family
  let npmWords = null;
  if (cmd === "npx" || cmd === "bunx") npmWords = rest;
  else if (cmd === "npm" && /^(exec|x)$/.test(rest[0] || "")) npmWords = rest.slice(1);
  else if ((cmd === "pnpm" || cmd === "yarn") && rest[0] === "dlx") npmWords = rest.slice(1);
  else if (cmd === "bun" && rest[0] === "x") npmWords = rest.slice(1);
  if (npmWords) {
    let spec = null;
    let i = 0;
    for (; i < npmWords.length; i++) {
      const w = npmWords[i];
      if (w === "--") { spec = spec ?? npmWords[i + 1]; i++; break; }
      if (w === "-p" || w === "--package") { spec = npmWords[++i]; continue; }
      if (w.startsWith("--package=")) { spec = w.slice(10); continue; }
      if (w.startsWith("-")) continue;
      spec = spec ?? w;
      break;
    }
    res.rest = npmWords.slice(i + 1);
    if (!spec) return res;
    const p = npmSpec(spec);
    Object.assign(res, { kind: p.kind === "registry" ? "npm" : p.kind, pkg: p.name, spec, pinned: p.pinned });
    if (p.kind === "registry" && !p.pinned) res.issues.push({ rule: "ASK101", message: `npm package ${spec} is run without an exact version${p.version ? ` (${p.version} is a range or tag)` : ""}; each start can fetch a new release.`, evidence: `${cmd} ${spec}` });
    if ((p.kind === "git" || p.kind === "url") && !p.pinned) res.issues.push({ rule: "ASK104", message: `Package source ${spec} is a git ref or URL without a commit SHA.`, evidence: spec });
    return res;
  }
  // Python family
  let pyWords = null;
  if (cmd === "uvx") pyWords = rest;
  else if (cmd === "uv" && rest[0] === "tool" && rest[1] === "run") pyWords = rest.slice(2);
  else if (cmd === "pipx" && rest[0] === "run") pyWords = rest.slice(1);
  if (pyWords) {
    let spec = null;
    let from = null;
    let i = 0;
    for (; i < pyWords.length; i++) {
      const w = pyWords[i];
      if (w === "--from" || w === "--spec") { from = pyWords[++i]; continue; }
      if (w.startsWith("--from=") || w.startsWith("--spec=")) { from = w.slice(w.indexOf("=") + 1); continue; }
      if (w === "--with" || w === "--python" || w === "-p" || w === "--index-url" || w === "--index") { i++; continue; }
      if (w.startsWith("-")) continue;
      spec = w;
      break;
    }
    res.rest = pyWords.slice(i + 1);
    const target = from || spec;
    if (!target) return res;
    const p = pySpec(target);
    Object.assign(res, { kind: p.kind === "registry" ? "pypi" : p.kind, pkg: p.name, spec: target, pinned: p.pinned });
    if (p.kind === "registry" && !p.pinned) res.issues.push({ rule: "ASK101", message: `Python package ${target} is run without an exact version; each start can fetch a new release.`, evidence: `${cmd} ${target}` });
    if ((p.kind === "git" || p.kind === "url") && !p.pinned) res.issues.push({ rule: "ASK104", message: `Package source ${target} is a git ref or URL without a commit SHA or hash.`, evidence: target });
    return res;
  }
  if ((cmd === "docker" || cmd === "podman") && rest[0] === "run") {
    const d = dockerRun(rest.slice(1));
    Object.assign(res, { kind: "docker", pkg: d.image, spec: d.image, pinned: d.pinned, rest: d.rest });
    if (d.image && !d.pinned) res.issues.push({ rule: "ASK101", severity: /without a digest/.test(d.tagNote) ? "medium" : "high", message: `Container image ${d.image} has ${d.tagNote}.`, evidence: d.image });
    if (d.hostAccess.length) res.issues.push({ rule: "ASK107", message: `Container has host access: ${d.hostAccess.join(", ")}.`, evidence: d.hostAccess.join(", ") });
    return res;
  }
  if (cmd === "deno" && rest[0] === "run") {
    const target = rest.slice(1).find((w) => !w.startsWith("-"));
    if (target && /^https?:/.test(target)) {
      Object.assign(res, { kind: "url", pkg: target, spec: target, pinned: /@v?\d+\.\d+\.\d+\//.test(target) });
      if (!res.pinned) res.issues.push({ rule: "ASK104", message: `Deno runs ${target} from a URL without a version.`, evidence: target });
    } else if (target && /^(npm|jsr):/.test(target)) {
      const p = npmSpec(target.replace(/^(npm|jsr):/, ""));
      Object.assign(res, { kind: "npm", pkg: p.name, spec: target, pinned: p.pinned });
      if (!p.pinned) res.issues.push({ rule: "ASK101", message: `Deno runs ${target} without an exact version.`, evidence: target });
    } else Object.assign(res, { kind: "local", pkg: target || null, pinned: true });
    return res;
  }
  if (cmd === "go" && rest[0] === "run") {
    const target = rest.slice(1).find((w) => !w.startsWith("-"));
    if (target && target.includes("@")) {
      const v = target.slice(target.lastIndexOf("@") + 1);
      Object.assign(res, { kind: "go", pkg: target, spec: target, pinned: v !== "latest" && /^v\d/.test(v) });
      if (!res.pinned) res.issues.push({ rule: "ASK101", message: `go run ${target} is not pinned to a version.`, evidence: target });
    } else Object.assign(res, { kind: "local", pkg: target || null, pinned: true });
    return res;
  }
  // Anything else (node script.js, python server.py, a binary on PATH): a local program.
  Object.assign(res, { kind: "local", pkg: words[0], pinned: null, rest });
  return res;
}

const TOKEN_PARAM = /^(token|access_token|api[_-]?key|apikey|key|secret|auth|password|sig|signature)$/i;

/** Findings for one server. `make(rule, fields)` builds a finding; `text` is the config file's text. */
export function checkServer(server, file, text, make) {
  const out = [];
  const where = { file: file.rel, line: lineOf(text, `"${server.name}"`) || lineOf(text, server.name) };
  const label = `MCP server "${server.name}"`;
  if (server.url) {
    let u = null;
    try { u = new URL(server.url.replace(/\$\{[^}]+\}/g, "x")); } catch { /* unparsable URL: leave it */ }
    if (u) {
      if (u.protocol === "http:" && !LOCAL_HOST.test(u.hostname)) out.push(make("ASK102", { ...where, message: `${label} is reached over plain HTTP at ${u.hostname}.`, evidence: `${u.protocol}//${u.hostname}` }));
      else if (!LOCAL_HOST.test(u.hostname) && !server.disabled) out.push(make("ASK103", { ...where, message: `${label} is a remote server at ${u.hostname}.`, evidence: u.hostname }));
      if (u.username || u.password) out.push(make("ASK105", { ...where, message: `${label} URL contains credentials (${redact(u.password || u.username)}).`, evidence: `credentials in URL ${redact(u.password || u.username)}` }));
      for (const [k, v] of u.searchParams) {
        if (TOKEN_PARAM.test(k) && v.length >= 12) out.push(make("ASK105", { ...where, message: `${label} URL carries a literal ${k}= value (${redact(v)}).`, evidence: `${k}=${redact(v)}` }));
      }
    }
  }
  let launch = null;
  if (server.command) {
    launch = analyzeLaunch(server.command, server.args);
    if (!server.disabled) {
      for (const i of launch.issues) out.push(make(i.rule, { ...where, line: lineOf(text, i.evidence?.split(" ").pop()) || where.line, severity: i.severity, message: `${label}: ${i.message}`, evidence: i.evidence }));
      const fsServer = /filesystem|(^|[^a-z])fs([^a-z]|$)/i.test(`${server.name} ${launch.pkg || ""}`);
      if (fsServer) {
        const roots = (launch.rest || []).filter((w) => !w.startsWith("-"));
        const broad = roots.filter((r) => HOME_OR_ROOT.test(r));
        if (broad.length) out.push(make("ASK108", { ...where, message: `${label} is given ${broad.join(", ")}.`, evidence: broad.join(", ") }));
      }
    }
  }
  if (server.autoApprove && !server.disabled) out.push(make("ASK106", { ...where, message: `${label} runs these tools without asking: ${server.autoApprove.slice(0, 8).join(", ")}${server.autoApprove.length > 8 ? ` and ${server.autoApprove.length - 8} more` : ""}.`, evidence: server.autoApprove.join(",") }));
  if (server.trust && !server.disabled) out.push(make("ASK106", { ...where, message: `${label} has "trust": true, which skips every tool confirmation for it.`, evidence: "trust: true" }));
  if (!server.disabled) out.push(...checkEnvOverrides(server.env, { file: file.rel, text }, `${label} env`, make));
  return { findings: out, launch };
}
