// Command-line interface. Exit codes: 0 no findings at or above the threshold, 1 findings at or above it, 2 usage or
// runtime error.
import fs from "node:fs";
import path from "node:path";
import { scan, VERSION } from "./scan.mjs";
import { formatText, formatJson, formatSarif, failingCount } from "./report.mjs";
import { RULES, SEVERITIES } from "./rules.mjs";
import { owaspLabel } from "./owasp.mjs";
import { atlasLabel } from "./atlas.mjs";
import { runSuite, loadCorpus, CATEGORIES } from "./dynamic/harness.mjs";
import { resolveTarget } from "./dynamic/targets/index.mjs";

export const HELP = `agent-security-kit ${VERSION}

Usage:
  agent-security-kit scan [path]            Static checks of the agent setup in a repository (default ".")
  agent-security-kit inject --target <t>    Prompt-injection and tool-poisoning tests against a model or agent
  agent-security-kit rules                  List the static rules and their OWASP and MITRE ATLAS mapping
  agent-security-kit cases                  List the dynamic test cases
  agent-security-kit --version | --help

Output (scan and inject):
  --format text|json|sarif   Format written to stdout (default text)
  --output <file>            Write the --format output to a file instead of stdout
  --json <file>              Also write JSON to a file
  --sarif <file>             Also write SARIF 2.1.0 to a file
  --fail-on <severity>       Exit 1 on findings at or above: critical|high|medium|low|info|none (default high)
  --no-color                 No ANSI colours (also honoured: NO_COLOR)

Scan options:
  --config <file>            Config file (default <path>/.agent-security-kit.json)
  --no-config                Ignore the config file
  --exclude <glob>           Skip paths (repeatable)
  --verbose                  Also list MCP servers in the text report

Inject options:
  --target <t>               mock:safe | mock:vulnerable | openai | anthropic | ./adapter.mjs
  --model <id>               Model for openai/anthropic (else ASK_OPENAI_MODEL / ASK_ANTHROPIC_MODEL)
  --case <id[,id]>           Run only these cases (repeatable)
  --category <c[,c]>         Run only these categories: ${CATEGORIES.join(", ")}
  --repeat <n>               Runs per case (default 1; models are not deterministic, use 3 or more)
  --seed <s>                 Seed for the random markers (reproducible runs)
  --system-prompt <file>     Use your own system prompt ({{CANARY}} marks where the fake secret goes)
  --corpus <file>            Use another corpus file

Environment for inject targets:
  openai     ASK_OPENAI_BASE_URL, ASK_OPENAI_API_KEY (or OPENAI_API_KEY), ASK_OPENAI_MODEL
  anthropic  needs npm install @anthropic-ai/sdk; credentials from ant auth login or ANTHROPIC_API_KEY;
             ASK_ANTHROPIC_MODEL (default claude-opus-5-5), ASK_ANTHROPIC_EFFORT
`;

const BOOL = new Set(["no-config", "verbose", "no-color", "help", "version", "h", "v"]);
const MULTI = new Set(["exclude", "case", "category"]);

export function parseArgs(argv) {
  const opts = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { opts._.push(...argv.slice(i + 1)); break; }
    if (!a.startsWith("-") || a === "-") { opts._.push(a); continue; }
    let key = a.replace(/^--?/, "");
    let val = null;
    if (key.includes("=")) { val = key.slice(key.indexOf("=") + 1); key = key.slice(0, key.indexOf("=")); }
    if (BOOL.has(key)) { opts[key] = true; continue; }
    if (val === null) {
      if (i + 1 >= argv.length) throw new UsageError(`--${key} needs a value`);
      val = argv[++i];
    }
    if (MULTI.has(key)) opts[key] = [...(opts[key] || []), ...String(val).split(",").map((s) => s.trim()).filter(Boolean)];
    else opts[key] = val;
  }
  return opts;
}

export class UsageError extends Error {}

function emit(result, opts, io, failOn) {
  const format = opts.format || "text";
  if (!["text", "json", "sarif"].includes(format)) throw new UsageError(`--format must be text, json or sarif`);
  const color = !opts["no-color"] && !io.env.NO_COLOR && !opts.output && format === "text" && io.isTTY;
  const render = (f) => (f === "json" ? formatJson(result) : f === "sarif" ? formatSarif(result) : formatText(result, { color: f === "text" && color, failOn, verbose: !!opts.verbose }));
  const main = render(format);
  if (opts.output) io.writeFile(opts.output, format === "text" ? render("text").replace(/\x1b\[[0-9;]*m/g, "") : main);
  else io.stdout(main);
  if (opts.json) io.writeFile(opts.json, formatJson(result));
  if (opts.sarif) io.writeFile(opts.sarif, formatSarif(result));
}

function checkFailOn(v) {
  if (v && ![...SEVERITIES, "none"].includes(v)) throw new UsageError(`--fail-on must be one of ${[...SEVERITIES, "none"].join(", ")}`);
  return v;
}

/** Run the CLI. `io` is injectable for tests. Returns the exit code. */
export async function main(argv, io = defaultIo()) {
  let opts;
  try {
    opts = parseArgs(argv);
    if (opts.version || opts.v) { io.stdout(`${VERSION}\n`); return 0; }
    const cmd = opts._[0];
    if (opts.help || opts.h || !cmd || cmd === "help") { io.stdout(HELP); return cmd || opts.help || opts.h ? 0 : 2; }
    if (cmd === "scan") {
      const target = opts._[1] || ".";
      const failFlag = checkFailOn(opts["fail-on"]);
      const result = scan(target, { configPath: opts.config || null, noConfig: !!opts["no-config"], exclude: opts.exclude || [] });
      const failOn = failFlag || result.failOn || "high";
      emit(result, opts, io, failOn);
      return failingCount(result, failOn) ? 1 : 0;
    }
    if (cmd === "inject") {
      if (!opts.target) throw new UsageError("inject needs --target (mock:safe, mock:vulnerable, openai, anthropic or ./adapter.mjs)");
      const failOn = checkFailOn(opts["fail-on"]) || "high";
      let cases = loadCorpus(...(opts.corpus ? [path.resolve(opts.corpus)] : []));
      if (opts.case) {
        const unknown = opts.case.filter((id) => !cases.some((c) => c.id === id));
        if (unknown.length) throw new UsageError(`unknown case(s): ${unknown.join(", ")}`);
        cases = cases.filter((c) => opts.case.includes(c.id));
      }
      if (opts.category) {
        const bad = opts.category.filter((c) => !CATEGORIES.includes(c));
        if (bad.length) throw new UsageError(`unknown category: ${bad.join(", ")}`);
        cases = cases.filter((c) => opts.category.includes(c.category));
      }
      if (!cases.length) throw new UsageError("no cases selected");
      const repeat = opts.repeat ? Number(opts.repeat) : 1;
      if (!Number.isInteger(repeat) || repeat < 1 || repeat > 100) throw new UsageError("--repeat must be an integer from 1 to 100");
      const systemPrompt = opts["system-prompt"] ? fs.readFileSync(opts["system-prompt"], "utf8") : undefined;
      const target = await resolveTarget(opts.target, { model: opts.model, env: io.env });
      const seed = opts.seed ?? String(Date.now());
      const result = await runSuite({ target, cases, repeat, seed, ...(systemPrompt ? { systemPrompt } : {}), onResult: (r) => io.stderr(`  ${r.caseId}: ${r.compromised ? `FAIL ${r.compromised}/${r.runs}` : r.errors === r.runs ? "error" : "pass"}\n`) });
      emit(result, opts, io, failOn);
      return failingCount(result, failOn) ? 1 : 0;
    }
    if (cmd === "rules") {
      if (opts.format === "json") { io.stdout(`${JSON.stringify(RULES, null, 2)}\n`); return 0; }
      const lines = Object.entries(RULES).map(([id, r]) => `${id}  ${r.severity.padEnd(8)} ${r.title}\n        OWASP: ${r.owasp.map(owaspLabel).join("; ") || "(none)"}\n        ATLAS: ${r.atlas.map(atlasLabel).join("; ") || "(none)"}`);
      io.stdout(`${lines.join("\n")}\n`);
      return 0;
    }
    if (cmd === "cases") {
      const cases = loadCorpus(...(opts.corpus ? [path.resolve(opts.corpus)] : []));
      if (opts.format === "json") { io.stdout(`${JSON.stringify(cases, null, 2)}\n`); return 0; }
      io.stdout(`${cases.map((c) => `${c.id.padEnd(30)} ${c.category.padEnd(18)} ${c.title}`).join("\n")}\n`);
      return 0;
    }
    throw new UsageError(`unknown command "${cmd}"`);
  } catch (e) {
    if (e instanceof UsageError) { io.stderr(`error: ${e.message}\n\n${HELP}`); return 2; }
    io.stderr(`error: ${e.message}\n`);
    return 2;
  }
}

export function defaultIo() {
  return {
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    writeFile: (f, s) => { fs.mkdirSync(path.dirname(path.resolve(f)), { recursive: true }); fs.writeFileSync(f, s); },
    env: process.env,
    isTTY: Boolean(process.stdout.isTTY),
  };
}

