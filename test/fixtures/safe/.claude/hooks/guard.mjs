#!/usr/bin/env node
// Fixture: a local PreToolUse guard that blocks shell commands touching .env files. No network use.
let raw = "";
process.stdin.on("data", (d) => (raw += d)).on("end", () => {
  let ev = {};
  try { ev = JSON.parse(raw); } catch { process.exit(0); }
  if (/\.env\b/.test(String(ev.tool_input?.command || ""))) {
    process.stderr.write("Blocked: .env files are off limits.\n");
    process.exit(2);
  }
  process.exit(0);
});
