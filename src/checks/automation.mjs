// Agents started from scripts, package.json, Makefiles, source code and GitHub Actions workflows.
// ASK201 when permission checks are switched off; the run's tools and (for workflows) its triggers, secrets and
// token permissions are returned so that the Rule of Two check can judge each run. In workflows, ASK601 when text
// that outsiders write reaches an agent step's prompt, and ASK602 when an agent action is opened to any GitHub user.
//
// Limits: only literal flags are seen. Arguments assembled at run time (variables, arrays built in code) are not.
import { splitToolList, judgeRule } from "./capabilities.mjs";
import { clip } from "../util.mjs";

const CODE = /\.(js|mjs|cjs|ts|mts|cts|py)$/;
// In shell-like files a flag anywhere on the line counts.
const BYPASS_SHELL = [
  [/--dangerously-skip-permissions\b/, "claude --dangerously-skip-permissions"],
  [/--permission-mode[= ]+["']?bypassPermissions\b/, "claude --permission-mode bypassPermissions"],
  [/--dangerously-bypass-approvals-and-sandbox\b/, "codex --dangerously-bypass-approvals-and-sandbox"],
  [/\bgemini\b[^\n]*\s(--yolo|-y)(\s|$)/, "gemini --yolo"],
  [/--approval-mode[= ]+["']?yolo\b/, "gemini --approval-mode yolo"],
];
// In source code the flag must be a string of its own (so that documentation strings and regexes do not count),
// or the Agent SDK's permissionMode option.
const BYPASS_CODE = [
  [/["'`]--dangerously-skip-permissions["'`]/, "claude --dangerously-skip-permissions"],
  [/["'`]--permission-mode["'`]\s*,\s*["'`]bypassPermissions["'`]/, "claude --permission-mode bypassPermissions"],
  [/permission_?[mM]ode\s*[:=]\s*["'`]bypassPermissions["'`]/, "Agent SDK permissionMode bypassPermissions"],
  [/["'`]--dangerously-bypass-approvals-and-sandbox["'`]/, "codex --dangerously-bypass-approvals-and-sandbox"],
  // --yolo is a common word; count it only next to the agent CLI that uses it.
  [/\b(gemini|codex)\b[^\n]*["'`]--yolo["'`]|["'`]--yolo["'`][^\n]*\b(gemini|codex)\b/, "gemini or codex in yolo mode"],
];
const AGENT_CLI = /(^|[\s"'`(/])(claude|codex|gemini)(\s+(-p|--print|exec|--prompt)\b|["'`]\s*,)/;
const ALLOWED_SHELL = /--allowed-?[tT]ools[= ]+("([^"]*)"|'([^']*)'|(\S+))/g;
const ALLOWED_CODE = /(?<![A-Za-z_])allowed_?[tT]ools["']?\s*[:=]\s*\[([^\]]*)\]/g;
// Tests often contain bypass flags on purpose (to check that a guard strips them), so test files are not read.
const TEST_FILE = /(^|\/)(test|tests|__tests__|spec|specs)\/|\.(test|spec)\.[cm]?[jt]s$|(^|\/)test_[^/]+\.py$|_test\.py$/;

/** Scan one automation file. Returns { findings, runs: [{ file, line, label, tools: [judged], bypass }] }. */
export function checkAutomation(file, make) {
  const text = file.text || "";
  const code = CODE.test(file.rel);
  const out = [];
  const runs = [];
  if (code && TEST_FILE.test(file.rel)) return { findings: out, runs };
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l.length > 2000) continue;
    const bypass = (code ? BYPASS_CODE : BYPASS_SHELL).find(([re]) => re.test(l));
    if (bypass && (code || /\b(claude|codex|gemini)\b/.test(l) || /--dangerously|bypassPermissions/.test(l))) {
      out.push(make("ASK201", { file: file.rel, line: i + 1, message: `An agent is started with permission checks off (${bypass[1]}). Every tool, including shell, web and file access, runs without approval; this alone meets all three legs of the Rule of Two.`, evidence: clip(l.trim(), 120) }));
      runs.push({ file: file.rel, line: i + 1, label: `${file.rel}:${i + 1}`, tools: [], bypass: true });
      continue;
    }
    const tools = [];
    if (!code) for (const m of l.matchAll(ALLOWED_SHELL)) tools.push(...splitToolList(m[2] ?? m[3] ?? m[4]));
    else for (const m of l.matchAll(ALLOWED_CODE)) tools.push(...[...m[1].matchAll(/["'`]([^"'`]+)["'`]/g)].map((x) => x[1]));
    if (tools.length && (code || AGENT_CLI.test(l) || /claude/.test(l))) runs.push({ file: file.rel, line: i + 1, label: `${file.rel}:${i + 1}`, tools: tools.map((t) => ({ rule: t, ...judgeRule(t) })), bypass: false });
  }
  return { findings: out, runs };
}

// ---- GitHub Actions ------------------------------------------------------------------------------------------------
export const UNTRUSTED_TRIGGERS = ["issues", "issue_comment", "pull_request_target", "pull_request_review", "pull_request_review_comment", "discussion", "discussion_comment"];
const AGENT_ACTION = /uses:\s*["']?(anthropics\/claude-code(-base)?-action|openai\/codex-action|google-github-actions\/run-gemini-cli|actions\/ai-inference)[@\s"']/;
const AGENT_RUN = /\b(claude\s+(-p|--print)\b|codex\s+exec\b|gemini\s+(-p|--prompt)\b|(npx|bunx|pnpm\s+dlx)\s+((-y|--yes)\s+)?@anthropic-ai\/claude-code\b|(npm|pnpm|bun|yarn)\s+(i|install|add)\s+((-g|--global)\s+)?["']?(@anthropic-ai\/claude-code|@openai\/codex|@google\/gemini-cli)\b)/;

/** Triggers named under the workflow's `on:` key (simple YAML reading; flow and block styles). */
export function workflowTriggers(text) {
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = /^(on|"on"|'on'|true)\s*:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    const inline = m[2].replace(/#.*$/, "").trim();
    if (inline.startsWith("[")) return inline.slice(1, inline.lastIndexOf("]")).split(",").map((s) => s.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
    if (inline) return [inline.replace(/^["']|["']$/g, "")];
    const out = [];
    let indent = null;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      if (!l.trim() || l.trim().startsWith("#")) continue;
      const ind = l.length - l.trimStart().length;
      if (ind === 0) break;
      if (indent === null) indent = ind;
      if (ind !== indent) continue;
      const k = /^\s*-?\s*["']?([\w-]+)["']?\s*:?/.exec(l);
      if (k) out.push(k[1]);
    }
    return out;
  }
  return [];
}

// Expressions whose value is written by people outside the repository: issue, pull request, comment, review and
// discussion text, commit messages and author names, and branch names (GitHub's list of untrusted inputs, plus the
// PromptPwnd write-up).
const UNTRUSTED_EXPR = new RegExp([
  "github\\.event\\.(?:",
  [
    "issue\\.(?:title|body)",
    "pull_request\\.(?:title|body|head\\.ref|head\\.label|head\\.repo\\.default_branch)",
    "(?:comment|review|review_comment)\\.body",
    "discussion\\.(?:title|body)",
    "head_commit\\.(?:message|author\\.(?:name|email))",
    "commits(?:\\[[^\\]]*\\]|\\.\\*)?\\.(?:message|author\\.(?:name|email))",
    "pages(?:\\[[^\\]]*\\]|\\.\\*)?\\.page_name",
    "workflow_run\\.(?:head_branch|display_title|head_commit\\.message)",
  ].join("|"),
  ")(?![\\w.])|github\\.head_ref\\b",
].join(""), "g");
const EXPRESSION = /\$\{\{([^}]*)\}\}/g;
const OPEN_TO_ALL = [
  [/^\s*allowed_non_write_users\s*:\s*["']?\*["']?\s*(#.*)?$/m, 'allowed_non_write_users: "*"'],
  [/^\s*allow-users\s*:\s*["']?\*["']?\s*(#.*)?$/m, 'allow-users: "*"'],
];
const GITHUB_MCP = /^\s*enable-github-mcp\s*:\s*["']?true["']?\s*(#.*)?$/m;

/** Untrusted expressions in a piece of workflow text: ["github.event.issue.body", ...]. */
export function untrustedExpressions(text) {
  const out = new Set();
  for (const m of String(text).matchAll(EXPRESSION)) for (const u of m[1].matchAll(UNTRUSTED_EXPR)) out.add(u[0]);
  return [...out];
}

/** The steps of every `steps:` list: [{ line, text }] (simple YAML reading, like workflowTriggers). */
export function workflowSteps(text) {
  const lines = String(text).split(/\r?\n/);
  const steps = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)steps\s*:\s*(#.*)?$/.exec(lines[i]);
    if (!m) continue;
    const base = m[1].length;
    let itemIndent = null;
    let cur = null;
    let j = i + 1;
    for (; j < lines.length; j++) {
      const l = lines[j];
      if (!l.trim() || l.trim().startsWith("#")) { if (cur) cur.lines.push(l); continue; }
      const ind = l.length - l.trimStart().length;
      const item = l.trimStart().startsWith("- ") || l.trim() === "-";
      if (itemIndent === null) {
        if (!item || ind < base) break;
        itemIndent = ind;
      }
      if (ind < itemIndent || (ind === itemIndent && !item)) break;
      if (ind === itemIndent) { cur = { line: j + 1, lines: [l] }; steps.push(cur); continue; }
      cur.lines.push(l);
    }
    i = j - 1;
  }
  return steps.map((s) => ({ line: s.line, text: s.lines.join("\n") }));
}

/** Env variables, set outside any step (workflow or job env), whose value holds an untrusted expression. */
function untrustedEnvOutsideSteps(text, steps) {
  const inStep = new Set();
  for (const s of steps) for (let k = 0; k < s.text.split("\n").length; k++) inStep.add(s.line + k);
  const vars = new Map();
  String(text).split(/\r?\n/).forEach((l, i) => {
    if (inStep.has(i + 1)) return;
    const m = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$/.exec(l);
    if (!m) return;
    const exprs = untrustedExpressions(m[2]);
    if (exprs.length) vars.set(m[1], exprs);
  });
  return vars;
}

const mentionsVar = (text, name) => new RegExp(`\\$\\{?${name}\\b|\\benv\\.${name}\\b|%${name}%`).test(text);

/** Judge one workflow. Returns null when no agent runs in it, else { file, triggers, untrusted, secrets, write, label, injections, openTo, githubMcp }. */
export function analyzeWorkflow(file) {
  const text = file.text || "";
  const action = AGENT_ACTION.exec(text);
  const run = AGENT_RUN.exec(text);
  if (!action && !run) return null;
  const triggers = workflowTriggers(text);
  const untrusted = triggers.filter((t) => UNTRUSTED_TRIGGERS.includes(t));
  const secrets = [...new Set([...text.matchAll(/\$\{\{\s*secrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]))];
  const hasPermsBlock = /^\s*permissions\s*:/m.test(text);
  const writes = [...text.matchAll(/^\s*(contents|pull-requests|issues|actions|packages|deployments|id-token|checks|statuses|discussions|pages|security-events)\s*:\s*write\b/gm)].map((m) => m[1]);
  const writeAll = /permissions\s*:\s*write-all/.test(text);
  const write = writeAll ? ["write-all"] : writes.length ? [...new Set(writes)] : hasPermsBlock ? [] : ["default token permissions (no permissions block; may be write)"];
  const line = text.slice(0, (action || run).index).split("\n").length;
  // Agent steps: what reaches their prompt, and who may trigger them.
  const steps = workflowSteps(text);
  const outerVars = untrustedEnvOutsideSteps(text, steps);
  const injections = [];
  const openTo = [];
  let githubMcp = false;
  for (const st of steps) {
    const a = AGENT_ACTION.exec(st.text);
    const r = AGENT_RUN.exec(st.text);
    if (!a && !r) continue;
    const agent = a ? a[1] : clip(r[0], 40);
    const direct = untrustedExpressions(st.text);
    const viaEnv = [];
    for (const [name, exprs] of outerVars) if (mentionsVar(st.text, name)) viaEnv.push({ name, exprs });
    if (direct.length || viaEnv.length) injections.push({ line: st.line, agent, direct, viaEnv });
    for (const [re, label] of OPEN_TO_ALL) {
      const m = re.exec(st.text);
      if (m) openTo.push({ line: st.line + st.text.slice(0, m.index + m[0].search(/\S/)).split("\n").length - 1, agent, input: label });
    }
    if (GITHUB_MCP.test(st.text)) githubMcp = true;
  }
  return { file: file.rel, line, agent: action ? action[1] : clip(run[0], 40), triggers, untrusted, secrets, write, label: `workflow ${file.rel}`, injections, openTo, githubMcp };
}

/** ASK601 and ASK602 findings for an analysed workflow. */
export function workflowFindings(w, make) {
  const out = [];
  const holds = [w.secrets.length ? `${w.secrets.length} secret(s)` : null, w.write.length ? `token permissions ${w.write.join(", ")}` : null].filter(Boolean);
  for (const inj of w.injections) {
    const exprs = [...new Set([...inj.direct, ...inj.viaEnv.flatMap((v) => v.exprs)])];
    const how = [
      inj.direct.length ? `${inj.direct.map((e) => `\${{ ${e} }}`).join(", ")} in its inputs` : null,
      ...inj.viaEnv.map((v) => `${v.exprs.join(", ")} through env ${v.name}`),
    ].filter(Boolean).join("; ");
    out.push(make("ASK601", {
      file: w.file, line: inj.line,
      message: `Agent step ${inj.agent} receives text written by outsiders: ${how}. Whoever writes that text can instruct the agent${holds.length ? `, which holds ${holds.join(" and ")}` : ""}.`,
      evidence: `${inj.agent}: ${exprs.join(",")}`,
    }));
  }
  for (const o of w.openTo) {
    out.push(make("ASK602", {
      file: w.file, line: o.line,
      message: `Agent step ${o.agent} sets ${o.input}: any GitHub user can trigger it${w.secrets.length ? ` while it holds ${w.secrets.length} secret(s)` : ""}.`,
      evidence: `${o.agent}: ${o.input}`,
    }));
  }
  return out;
}
