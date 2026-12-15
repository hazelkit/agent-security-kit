// Hooks: commands that agents run automatically on events (Claude Code settings and plugins, Cursor hooks.json),
// plus Claude Code's statusLine and apiKeyHelper commands. ASK301 download-and-execute, ASK302 network, ASK303
// unpinned package, ASK304 script outside the repository. Hook scripts inside the repository are read and checked
// for download-and-execute and network use.
import fs from "node:fs";
import path from "node:path";
import { clip, lineOf, lineAt, shellSplit } from "../util.mjs";
import { findRemoteExec } from "./text.mjs";
import { analyzeLaunch } from "./mcp.mjs";

/** Collect hook commands from a parsed settings or hooks file: [{ event, matcher, command }]. */
export function collectHooks(json) {
  const out = [];
  const hooks = json && typeof json === "object" ? json.hooks : null;
  if (hooks && typeof hooks === "object" && !Array.isArray(hooks)) {
    for (const [event, list] of Object.entries(hooks)) {
      if (!Array.isArray(list)) continue;
      for (const entry of list) {
        if (!entry || typeof entry !== "object") continue;
        if (Array.isArray(entry.hooks)) {
          for (const h of entry.hooks) if (h && typeof h.command === "string") out.push({ event, matcher: entry.matcher ?? null, command: h.command });
        } else if (typeof entry.command === "string") out.push({ event, matcher: entry.matcher ?? null, command: entry.command });
      }
    }
  }
  if (json?.statusLine && typeof json.statusLine.command === "string") out.push({ event: "statusLine", matcher: null, command: json.statusLine.command });
  if (typeof json?.apiKeyHelper === "string") out.push({ event: "apiKeyHelper", matcher: null, command: json.apiKeyHelper });
  return out;
}

const NET_CMD = /(^|[\s;&|(`"'])(curl|wget|nc|ncat|netcat|socat|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(\s|$)|https?:\/\//i;
const NET_IN_SCRIPT = [
  /^[^#\n]*(^|[\s;&|(`])(curl|wget)\s+\S/m,
  /\b(requests|httpx)\.(get|post|put|patch|delete|request)\(/,
  /\burllib\.request\b|\burlopen\(|\bhttp\.client\b/,
  /\bfetch\(\s*["'`h]|\bhttps?\.(request|get)\(|\baxios\b|\bundici\b/,
];
const SCRIPT_WORD = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|ps1|pl)$/;

function substitute(cmd, vars) {
  let s = String(cmd);
  for (const [k, v] of Object.entries(vars)) {
    if (!v) continue;
    s = s.replaceAll(`\${${k}}`, v).replaceAll(`$${k}`, v);
  }
  return s;
}

/**
 * Check hooks of one file. ctx: { root (abs repo root), projectDir (abs), pluginRoot (abs or null) }.
 * Returns { findings, inventory: [{ file, event, matcher, command, script }] }.
 */
export function checkHooks(hooks, file, make, ctx) {
  const out = [];
  const inventory = [];
  const text = file.text || "";
  for (const h of hooks) {
    const where = { file: file.rel, line: lineOf(text, h.command.slice(0, 40)) };
    const label = `${h.event}${h.matcher ? ` (${h.matcher})` : ""} hook`;
    for (const r of findRemoteExec(h.command)) out.push(make("ASK301", { ...where, message: `${label} downloads and runs remote code: "${clip(r.match, 100)}"`, evidence: clip(r.match, 100) }));
    if (NET_CMD.test(h.command) && !findRemoteExec(h.command).length) out.push(make("ASK302", { ...where, message: `${label} command uses the network: "${clip(h.command, 100)}"`, evidence: clip(h.command, 100) }));
    const resolved = substitute(h.command, { CLAUDE_PROJECT_DIR: ctx.projectDir, CLAUDE_PLUGIN_ROOT: ctx.pluginRoot });
    const words = shellSplit(resolved.split(/&&|\|\||;|\|/)[0]);
    const launch = analyzeLaunch(words[0], words.slice(1));
    for (const i of launch.issues) {
      if (i.rule === "ASK101") out.push(make("ASK303", { ...where, message: `${label}: ${i.message}`, evidence: i.evidence }));
    }
    let script = null;
    for (const w of words) {
      if (!SCRIPT_WORD.test(w) && !/^(\.\/|~\/)/.test(w)) continue;
      const home = w.startsWith("~/") || /^\$HOME\b|^\$\{HOME\}/.test(w);
      const abs = home ? null : path.resolve(ctx.projectDir, w);
      const inside = abs && (abs === ctx.root || abs.startsWith(ctx.root + path.sep));
      if (!inside) {
        if (SCRIPT_WORD.test(w) || home) out.push(make("ASK304", { ...where, message: `${label} runs ${home ? w : path.basename(w)} from outside the repository.`, evidence: home ? w : `outside: ${path.basename(w)}` }));
        continue;
      }
      let body = null;
      try { if (fs.statSync(abs).isFile() && fs.statSync(abs).size < 1024 * 1024) body = fs.readFileSync(abs, "utf8"); } catch { body = null; }
      if (body === null) continue;
      script = path.relative(ctx.root, abs).split(path.sep).join("/");
      const remote = findRemoteExec(body);
      for (const r of remote) out.push(make("ASK301", { file: script, line: lineAt(body, r.index), message: `Script run by the ${label} (${file.rel}) downloads and runs remote code: "${clip(r.match, 100)}"`, evidence: clip(r.match, 100) }));
      const net = remote.length ? null : NET_IN_SCRIPT.map((re) => re.exec(body)).find(Boolean);
      if (net) out.push(make("ASK302", { file: script, line: lineAt(body, net.index), severity: "low", message: `Script run by the ${label} (${file.rel}) makes network calls ("${clip(net[0], 60)}"). Hooks see tool inputs and outputs; check what it sends.`, evidence: clip(net[0], 60) }));
      break;
    }
    inventory.push({ file: file.rel, event: h.event, matcher: h.matcher, command: clip(h.command, 160), script });
  }
  return { findings: out, inventory };
}
