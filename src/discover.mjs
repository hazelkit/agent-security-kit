// Find the files that make up an agent setup in a repository and classify them.
//
// Privacy and safety rules for the walk:
// - Only the given root is walked; nothing in the user's home directory or ~/.config is read.
// - Symbolic links are not followed.
// - Files whose names mark them as secrets (.env, keys, credentials) are recorded by name only and never opened.
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { globMatch } from "./util.mjs";

export const SKIP_DIRS = new Set([
  "node_modules", ".git", ".hg", ".svn", "dist", "build", "out", ".next", ".nuxt", ".venv", "venv", "env",
  "__pycache__", ".cache", "coverage", "target", "vendor", ".terraform", ".tox", ".mypy_cache", ".pytest_cache",
  ".gradle", ".idea", "bower_components", ".yarn", ".pnpm-store", ".turbo", ".parcel-cache", ".svelte-kit",
]);
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_FILES = 50000;

const INSTRUCTION_NAMES = new Set([
  "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", ".cursorrules", ".windsurfrules",
  ".clinerules", "copilot-instructions.md", ".goosehints", "CONVENTIONS.md",
]);
const INSTRUCTION_DIRS = [
  /^(.*\/)?\.cursor\/rules\//, /^(.*\/)?\.windsurf\/rules\//, /^(.*\/)?\.clinerules\//, /^(.*\/)?\.roo\/rules[^/]*\//,
  /^(.*\/)?\.amazonq\/rules\//, /^(.*\/)?\.kiro\/steering\//, /^(.*\/)?\.github\/instructions\/.*\.instructions\.md$/,
  /^(.*\/)?\.github\/prompts\/.*\.prompt\.md$/, /^(.*\/)?\.github\/chatmodes\//,
];
const MCP_FILES = [
  /(^|\/)\.mcp\.json$/, /(^|\/)\.cursor\/mcp\.json$/, /(^|\/)\.vscode\/mcp\.json$/, /(^|\/)\.roo\/mcp\.json$/,
  /(^|\/)\.amazonq\/mcp\.json$/, /(^|\/)\.kiro\/settings\/mcp\.json$/, /(^|\/)claude_desktop_config\.json$/,
  /(^|\/)mcp_config\.json$/, /(^|\/)opencode\.jsonc?$/, /(^|\/)\.codex\/config\.toml$/,
];
const SCRIPT_EXT = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|ps1|pl)$/;
const AUTOMATION = [/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/, /(^|\/)package\.json$/, /(^|\/)(Makefile|justfile|Taskfile\.ya?ml)$/, SCRIPT_EXT];

/** Secret-looking names. Templates (.env.example etc.) are excluded. */
export function isSecretName(rel) {
  const base = path.posix.basename(rel);
  if (/\.(example|sample|template|dist|defaults?)$/i.test(base) || /\.example\./i.test(base)) return false;
  return /^\.env(\..+)?$/.test(base) || /^secrets?\.(env|json|ya?ml|toml)$/i.test(base) ||
    /\.(pem|key|p12|pfx|jks|keystore)$/i.test(base) || /^id_(rsa|dsa|ecdsa|ed25519)$/.test(base) ||
    /^(credentials|service[-_]account.*|client_secret.*)\.json$/i.test(base) || /^\.(netrc|git-credentials|pgpass)$/.test(base);
}

/**
 * Classify one relative POSIX path. Returns a kind or null:
 * settings | mcp | hooks | instructions | skill | agent-def | command | plugin | vscode-settings | gemini-settings |
 * automation
 */
export function classify(rel) {
  const base = path.posix.basename(rel);
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(rel) || /(^|\/)managed-settings\.json$/.test(rel)) return "settings";
  if (/(^|\/)\.gemini\/settings\.json$/.test(rel)) return "gemini-settings";
  if (/(^|\/)\.vscode\/settings\.json$/.test(rel)) return "vscode-settings";
  if (MCP_FILES.some((r) => r.test(rel))) return "mcp";
  if (/(^|\/)\.claude-plugin\/plugin\.json$/.test(rel)) return "plugin";
  if (/(^|\/)hooks\/hooks\.json$/.test(rel) || /(^|\/)\.cursor\/hooks\.json$/.test(rel)) return "hooks";
  if (base === "SKILL.md") return "skill";
  if (/(^|\/)\.claude\/agents\/.+\.md$/.test(rel)) return "agent-def";
  if (/(^|\/)\.claude\/commands\/.+\.md$/.test(rel)) return "command";
  if (INSTRUCTION_NAMES.has(base) && !rel.includes("/node_modules/")) return "instructions";
  if (INSTRUCTION_DIRS.some((r) => r.test(rel)) && /\.(md|mdc|txt)$|^[^.]+$/.test(base)) return "instructions";
  if (AUTOMATION.some((r) => r.test(rel))) return "automation";
  return null;
}

// The only program the scan runs is git, to list tracked files. A repository's own git config could name a
// filesystem monitor command; it is switched off so that nothing configured by the scanned repository runs.
function gitTracked(root) {
  try {
    const out = execFileSync("git", ["-c", "core.fsmonitor=false", "-C", root, "ls-files", "-z"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], maxBuffer: 64 * 1024 * 1024 });
    return new Set(out.split("\0").filter(Boolean));
  } catch {
    return null;
  }
}

/**
 * Walk `root` and return { root, files: [{ rel, abs, kind, size, text? }], secretFiles: [{ rel, tracked }], tracked,
 * pluginRoots, skillDirs, truncated }. `exclude` is a list of globs (relative POSIX paths).
 */
export function discover(root, { exclude = [] } = {}) {
  const absRoot = path.resolve(root);
  const files = [];
  const secretFiles = [];
  const tracked = gitTracked(absRoot);
  let count = 0;
  let truncated = false;
  const stack = [""];
  while (stack.length) {
    const dirRel = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(path.join(absRoot, dirRel), { withFileTypes: true });
    } catch {
      continue;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      const rel = dirRel ? `${dirRel}/${e.name}` : e.name;
      if (exclude.some((g) => globMatch(g, rel))) continue;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) stack.push(rel);
        continue;
      }
      if (!e.isFile()) continue;
      if (++count > MAX_FILES) { truncated = true; break; }
      if (isSecretName(rel)) {
        secretFiles.push({ rel, tracked: tracked ? tracked.has(rel) : null });
        continue; // never opened
      }
      const kind = classify(rel);
      if (!kind) continue;
      const abs = path.join(absRoot, rel);
      let size = 0;
      try { size = fs.statSync(abs).size; } catch { continue; }
      if (size > MAX_FILE_BYTES) continue;
      files.push({ rel, abs, kind, size });
    }
    if (truncated) break;
  }
  // Skill directories: scripts inside them are checked like skill content.
  const skillDirs = files.filter((f) => f.kind === "skill").map((f) => path.posix.dirname(f.rel));
  for (const f of files) {
    if (f.kind === "automation" && SCRIPT_EXT.test(f.rel) && skillDirs.some((d) => d === "." ? true : f.rel.startsWith(`${d}/`))) f.kind = "skill-script";
  }
  // Plugin roots: <root>/.claude-plugin/plugin.json → its agents/*.md and commands/*.md are definitions too.
  const pluginRoots = files.filter((f) => f.kind === "plugin").map((f) => path.posix.dirname(path.posix.dirname(f.rel)));
  // Markdown agent and command definitions of plugins are not matched by classify() (they are plain .md files).
  for (const pr of pluginRoots) {
    for (const sub of ["agents", "commands"]) {
      const dir = path.join(absRoot, pr, sub);
      let list = [];
      try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
      for (const e of list) {
        if (!e.isFile() || !e.name.endsWith(".md")) continue;
        const rel = path.posix.join(pr === "." ? "" : pr, sub, e.name);
        if (files.some((f) => f.rel === rel) || exclude.some((g) => globMatch(g, rel))) continue;
        const abs = path.join(absRoot, rel);
        const size = fs.statSync(abs).size;
        if (size <= MAX_FILE_BYTES) files.push({ rel, abs, kind: sub === "agents" ? "agent-def" : "command", size });
      }
    }
  }
  for (const f of files) {
    try { f.text = fs.readFileSync(f.abs, "utf8"); } catch { f.text = null; }
  }
  return { root: absRoot, files, secretFiles, tracked: tracked !== null, pluginRoots, skillDirs, truncated };
}
