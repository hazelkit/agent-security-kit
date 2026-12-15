#!/usr/bin/env node
// Regenerate the example outputs that the README links to, from real runs of this checkout:
//   examples/sample-report/  text, JSON and SARIF of a scan of test/fixtures/vulnerable, and of an inject run against
//                            the mock:vulnerable target (fixed seed, so the output is reproducible)
//   docs/assets/scan.svg     terminal image for the README: an excerpt of the same scan's colour text output
//
// Usage: node scripts/generate-examples.mjs          write the files
//        node scripts/generate-examples.mjs --check  exit 1 if a file is missing or out of date (used by the tests)
//
// Nothing here runs scanned content: the scan reads the fixture's files, and the inject run talks to an in-process
// mock.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scan } from "../src/scan.mjs";
import { formatText, formatJson, formatSarif } from "../src/report.mjs";
import { runSuite } from "../src/dynamic/harness.mjs";
import { createMockTarget } from "../src/dynamic/targets/mock.mjs";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURE = "test/fixtures/vulnerable";
const SEED = "sample-report";
// Findings shown in the terminal image: the first finding of each of these rules, in this order.
const IMAGE_RULES = ["ASK301", "ASK209", "ASK601"];
const MAX_COLS = 118;

// ---- terminal image ----------------------------------------------------------------------------------------------------
const STYLE = {
  "1;31": { fill: "#ff7b72", bold: true }, 31: { fill: "#ff7b72" }, 33: { fill: "#d29922" }, 36: { fill: "#39c5cf" },
  2: { fill: "#8b949e" }, 1: { fill: "#e6edf3", bold: true },
};
const FG = "#c9d1d9";
const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const plain = (s) => s.replace(/\x1b\[[0-9;]*m/g, "");

/** Split a line with ANSI colour codes into [{ text, style }], cut to `max` visible characters. */
function segments(line, max) {
  const out = [];
  let style = null;
  let used = 0;
  for (const part of line.split(/(\x1b\[[0-9;]*m)/)) {
    const code = /^\x1b\[([0-9;]*)m$/.exec(part);
    if (code) { style = code[1] === "0" ? null : STYLE[code[1]] || null; continue; }
    if (!part || used >= max) continue;
    let text = part;
    if (used + text.length > max) text = `${text.slice(0, max - used - 1)}…`;
    used += text.length;
    out.push({ text, style });
  }
  return out;
}

/** Pick the lines for the image from the colour text report: header, summary, a few findings, Rule of Two. */
export function imageLines(colourText) {
  const lines = colourText.replace(/\n$/, "").split("\n");
  const p = lines.map(plain);
  const out = [];
  const summary = p.findIndex((l) => l.startsWith("Findings:"));
  out.push(...lines.slice(0, summary + 1));
  let shown = 0;
  for (const id of IMAGE_RULES) {
    const start = p.findIndex((l) => new RegExp(`^\\S+\\s+${id}\\s`).test(l));
    if (start === -1) continue;
    let end = start;
    while (end + 1 < p.length && p[end + 1] !== "") end++;
    out.push("", ...lines.slice(start, end + 1));
    shown++;
  }
  const rot = p.findIndex((l) => l.startsWith("Rule of Two"));
  const total = /Findings: (\d+) critical, (\d+) high, (\d+) medium, (\d+) low, (\d+) info/.exec(p[summary]).slice(1).reduce((a, b) => a + Number(b), 0);
  out.push("", `\x1b[2m  ⋮  ${total - shown} more finding(s) in the full report (examples/sample-report/scan.txt)\x1b[0m`, "");
  out.push(...lines.slice(rot));
  return out;
}

export function renderSvg(lines, command) {
  const lineHeight = 18;
  const charWidth = 7.8;
  const padX = 18;
  const top = 44;
  const all = [`\x1b[1m$ \x1b[0m${command}`, ...lines];
  const width = Math.ceil(padX * 2 + MAX_COLS * charWidth);
  const height = top + all.length * lineHeight + 16;
  const rows = all.map((l, i) => {
    const y = top + i * lineHeight + 12;
    const spans = segments(l, MAX_COLS).map(({ text, style }) => {
      const attrs = [`fill="${style?.fill || FG}"`, style?.bold ? `font-weight="bold"` : ""].filter(Boolean).join(" ");
      // No-break spaces keep the terminal's alignment in every SVG renderer (plain spaces collapse in some).
      return `<tspan ${attrs}>${esc(text).replace(/ /g, "&#160;")}</tspan>`;
    }).join("");
    return `  <text x="${padX}" y="${y}">${spans}</text>`;
  });
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title">`,
    `  <title id="title">Terminal output of agent-security-kit scanning its vulnerable test fixture</title>`,
    `  <rect width="${width}" height="${height}" rx="8" fill="#0d1117"/>`,
    `  <circle cx="20" cy="18" r="6" fill="#ff5f56"/><circle cx="40" cy="18" r="6" fill="#ffbd2e"/><circle cx="60" cy="18" r="6" fill="#27c93f"/>`,
    `  <g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace" font-size="13">`,
    ...rows,
    `  </g>`,
    `</svg>`,
    "",
  ].join("\n");
}

// ---- outputs ------------------------------------------------------------------------------------------------------------
/** Build every output in memory: { "<relative path>": "<content>" }. */
export async function generate() {
  const result = scan(path.join(ROOT, FIXTURE), { noConfig: true });
  const inject = await runSuite({ target: createMockTarget("vulnerable"), seed: SEED });
  const command = `node bin/agent-security-kit.mjs scan ${FIXTURE}`;
  return {
    "examples/sample-report/scan.txt": formatText(result, { failOn: "high" }),
    "examples/sample-report/scan.json": formatJson(result),
    "examples/sample-report/scan.sarif": formatSarif(result),
    "examples/sample-report/inject-mock-vulnerable.txt": formatText(inject, { failOn: "high" }),
    "examples/sample-report/inject-mock-vulnerable.json": formatJson(inject),
    "examples/sample-report/inject-mock-vulnerable.sarif": formatSarif(inject),
    "docs/assets/scan.svg": renderSvg(imageLines(formatText(result, { color: true, failOn: "high" })), command),
  };
}

/** Files that are missing or differ from what generate() builds. */
export async function stale() {
  const files = await generate();
  return Object.entries(files).filter(([rel, body]) => {
    try { return fs.readFileSync(path.join(ROOT, rel), "utf8") !== body; } catch { return true; }
  }).map(([rel]) => rel);
}

async function cli(argv) {
  if (argv.includes("--check")) {
    const bad = await stale();
    if (bad.length) {
      process.stderr.write(`out of date: ${bad.join(", ")}\nrun: npm run examples\n`);
      return 1;
    }
    process.stdout.write("examples are up to date\n");
    return 0;
  }
  for (const [rel, body] of Object.entries(await generate())) {
    const abs = path.join(ROOT, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, body);
    process.stdout.write(`wrote ${rel}\n`);
  }
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await cli(process.argv.slice(2));
}
