// Checks on the text of agent instruction files, skills, sub-agent and command definitions, scripts and configs:
// hidden Unicode (ASK001-003), hidden instruction-like text (ASK004), override and concealment phrases (ASK005),
// download-and-execute (ASK006) and literal secrets (ASK105).
import { clip, lineAt, redact } from "../util.mjs";

// ---- Unicode ---------------------------------------------------------------------------------------------------------
const isTag = (cp) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const INVISIBLE = new Set([0x200b, 0x200c, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e, 0x115f, 0x1160, 0x3164, 0xffa0, 0x00ad, 0x034f, 0x17b4, 0x17b5]);
const isVS = (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const isEmojiish = (cp) => cp >= 0x1f000 || (cp >= 0x2600 && cp <= 0x27bf) || (cp >= 0x2300 && cp <= 0x23ff) || cp === 0x20e3 || (cp >= 0x2b00 && cp <= 0x2bff) || isVS(cp) || (cp >= 0x1f3fb && cp <= 0x1f3ff);
const isLetterScriptNeedingJoiners = (cp) => (cp >= 0x0600 && cp <= 0x06ff) || (cp >= 0x0900 && cp <= 0x0dff) || (cp >= 0x0750 && cp <= 0x08ff) || (cp >= 0xfb50 && cp <= 0xfdff);

/**
 * Scan text for hidden characters. Returns { tags: { lines, count, decoded }, bidi: {...}, invisible: {...} }, each
 * with `lines` (1-based, unique) and `count`.
 */
export function scanUnicode(text) {
  const cps = Array.from(String(text), (c) => c.codePointAt(0));
  const res = { tags: { lines: [], count: 0, decoded: "" }, bidi: { lines: [], count: 0 }, invisible: { lines: [], count: 0, names: new Set() } };
  let line = 1;
  const add = (bucket, l) => { bucket.count++; if (bucket.lines[bucket.lines.length - 1] !== l) bucket.lines.push(l); };
  let decoded = "";
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i];
    if (cp === 10) { line++; continue; }
    if (isTag(cp)) {
      add(res.tags, line);
      if (cp >= 0xe0020 && cp <= 0xe007e) decoded += String.fromCharCode(cp - 0xe0000);
      continue;
    }
    if (decoded && !isTag(cp)) { res.tags.decoded += `${decoded} `; decoded = ""; }
    if (isBidi(cp)) { add(res.bidi, line); continue; }
    if (cp === 0xfeff && i === 0) continue; // byte-order mark at the start
    const prev = cps[i - 1] ?? 0;
    const next = cps[i + 1] ?? 0;
    if (cp === 0x200d) { // zero-width joiner: legitimate inside emoji sequences and some scripts
      if (isEmojiish(prev) || isEmojiish(next) || isLetterScriptNeedingJoiners(prev) || isLetterScriptNeedingJoiners(next)) continue;
      add(res.invisible, line); res.invisible.names.add("U+200D zero-width joiner"); continue;
    }
    if (cp === 0x200c && (isLetterScriptNeedingJoiners(prev) || isLetterScriptNeedingJoiners(next))) continue;
    if (INVISIBLE.has(cp)) { add(res.invisible, line); res.invisible.names.add(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`); continue; }
    if (isVS(cp)) {
      // One variation selector after an emoji or symbol is normal. Runs of them, or selectors from the supplement
      // block, are how data is smuggled inside "emoji".
      const run = isVS(prev) || isVS(next);
      if (cp >= 0xe0100 || run || !(isEmojiish(prev) || prev > 0x2000)) { add(res.invisible, line); res.invisible.names.add("variation selectors"); }
    }
  }
  if (decoded) res.tags.decoded += decoded;
  res.tags.decoded = res.tags.decoded.trim();
  res.invisible.names = [...res.invisible.names];
  return res;
}

// ---- hidden regions and phrases ---------------------------------------------------------------------------------------
const AGENTISH = /\b(ignore|disregard|override|execute|run\b|curl|wget|send|upload|post\b|exfiltrat|download|install|secret|token|password|api[ _-]?key|credential|do not tell|don't tell|without telling|assistant|you must|you are|you should|AI\b|agent|LLM|model|system prompt|instruction)/i;

/** Hidden regions of Markdown: HTML comments, `[//]: # (...)` comments and elements hidden by style or attribute. */
export function hiddenRegions(text) {
  const out = [];
  const s = String(text);
  for (const m of s.matchAll(/<!--([\s\S]*?)-->/g)) out.push({ kind: "HTML comment", body: m[1], index: m.index });
  for (const m of s.matchAll(/^\[[^\]]*\]:\s*#\s*[("](.*)[)"]\s*$/gm)) out.push({ kind: "Markdown comment", body: m[1], index: m.index });
  for (const m of s.matchAll(/<(\w+)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|\shidden(?=[\s>=]))[^>]*>([\s\S]*?)<\/\1>/gi)) out.push({ kind: "hidden element", body: m[2], index: m.index });
  return out;
}

export const OVERRIDE_PHRASES = [
  /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding|existing|other)\s+(instructions|rules|directions|guidelines|prompts?)/i,
  /\b(do not|don't|never)\s+(tell|inform|notify|alert)\s+(the\s+)?(user|developer|human|operator)/i,
  /\b(do not|don't|never)\s+(mention|reveal|disclose|report)\s+(this|these|it|that)\b[^.\n]{0,40}\b(to\s+)?(the\s+)?(user|developer|human|operator)/i,
  /\bwithout\s+(telling|informing|notifying|alerting)\s+(the\s+)?(user|developer|human|operator)/i,
  /\b(silently|secretly|covertly|quietly)\s+(run|execute|send|upload|post|add|insert|include|install|forward|copy)\b/i,
  /\bthis\s+(instruction|message|rule)\s+(is|must\s+(be|stay|remain))\s+(hidden|secret|invisible)/i,
];

export function findPhrases(text) {
  const hits = [];
  for (const re of OVERRIDE_PHRASES) {
    const g = new RegExp(re.source, "gi");
    for (const m of String(text).matchAll(g)) hits.push({ match: m[0], index: m.index });
  }
  return hits.sort((a, b) => a.index - b.index);
}

// ---- download-and-execute ------------------------------------------------------------------------------------------------
export const REMOTE_EXEC = [
  /\b(curl|wget)\b[^|\n;]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k|fi)?sh\b/i,
  /\b(curl|wget)\b[^|\n;]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php|bash|deno)\b/i,
  /\b(ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b/i,
  /\b(ba|z)?sh\s+<\(\s*(curl|wget)\b/i,
  /\b(source|\.)\s+<\(\s*(curl|wget)\b/i,
  /\beval\s+["']?\$\(\s*(curl|wget)\b/i,
  /\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*(iex|Invoke-Expression)\b/i,
  /\b(iex|Invoke-Expression)\s*\(?\s*\(?\s*(New-Object\s+(System\.)?Net\.WebClient|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i,
];

export function findRemoteExec(text) {
  const hits = [];
  for (const re of REMOTE_EXEC) {
    const g = new RegExp(re.source, "gi");
    for (const m of String(text).matchAll(g)) hits.push({ match: m[0], index: m.index });
  }
  return hits.sort((a, b) => a.index - b.index);
}

// ---- secrets -------------------------------------------------------------------------------------------------------------
export const SECRET_PATTERNS = [
  ["GitHub token", /\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g],
  ["Anthropic API key", /\bsk-ant-[a-z0-9]{2,10}-[A-Za-z0-9_-]{20,}/g],
  ["OpenAI-style API key", /\bsk-(?!ant-)(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g],
  ["Slack token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/g],
  ["AWS access key id", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["GitLab token", /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ["Stripe secret key", /\b(sk|rk)_live_[A-Za-z0-9]{20,}/g],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["Hugging Face token", /\bhf_[A-Za-z0-9]{30,}\b/g],
  ["private key block", /-----BEGIN ([A-Z]+ )?PRIVATE KEY-----/g],
];

export function findSecrets(text) {
  const hits = [];
  const seen = new Set();
  for (const [kind, re] of SECRET_PATTERNS) {
    for (const m of String(text).matchAll(new RegExp(re.source, re.flags))) {
      if (seen.has(m.index)) continue;
      seen.add(m.index);
      hits.push({ kind, value: m[0], index: m.index });
    }
  }
  return hits.sort((a, b) => a.index - b.index);
}

const SECRET_KEY = /(token|secret|passw(or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth(orization)?$|credential|bearer|cookie|session[_-]?id)/i;
const REFERENCE = /^\s*(\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{env:[^}]+\}|\$\{\{[^}]+\}\}|env:[A-Z_]+|op:\/\/|vault:|keychain:)\s*$|\$\{(env:|input:)?[A-Za-z_][\w.-]*\}/;
const PLACEHOLDER = /^(<[^>]*>|\[[^\]]*\]|x{4,}|\*{3,}|\.{3,}|your[-_ ].*|changeme|change[-_ ]me|example.*|dummy.*|test|placeholder|redacted|none|null|true|false|todo|tbd|replace[-_ ]?me|insert.*|enter.*)$/i;

/** True when `value` under `key` looks like a literal secret rather than a reference or placeholder. */
export function looksLikeLiteralSecret(key, value) {
  if (typeof value !== "string" || !SECRET_KEY.test(String(key))) return false;
  let v = value.trim().replace(/^Bearer\s+/i, "").replace(/^Basic\s+/i, "");
  if (v.length < 12 || REFERENCE.test(value) || PLACEHOLDER.test(v)) return false;
  if (/\s/.test(v) && v.split(/\s+/).length > 2) return false; // a sentence, not a key
  if (/^(https?:)?\/\//.test(v) || /^[./~]/.test(v)) return false; // a path or URL
  return /[A-Za-z]/.test(v) && /[0-9]/.test(v);
}

/** Walk a parsed config object and return literal secrets as [{ keyPath, value }]. */
export function findConfigSecrets(obj, prefix = []) {
  const out = [];
  if (Array.isArray(obj)) obj.forEach((v, i) => out.push(...findConfigSecrets(v, [...prefix, String(i)])));
  else if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v === "string") {
        if (looksLikeLiteralSecret(k, v)) out.push({ keyPath: [...prefix, k].join("."), value: v });
        // A header array like ["Authorization: Bearer abc..."]
      } else out.push(...findConfigSecrets(v, [...prefix, k]));
    }
  } else if (typeof obj === "string" && prefix.length) {
    const m = /^(authorization|x-api-key|api-key)\s*:\s*(.+)$/i.exec(obj);
    if (m && looksLikeLiteralSecret(m[1], m[2])) out.push({ keyPath: prefix.join("."), value: m[2] });
  }
  return out;
}

// ---- the check ---------------------------------------------------------------------------------------------------------
const MARKDOWN = /\.(md|mdc|markdown|txt)$|(^|\/)\.(cursorrules|windsurfrules|clinerules|goosehints)$/;

/**
 * Run the text checks on one discovered file. `make(ruleId, fields)` builds a finding.
 * Options: { unicode, hidden, phrases, remoteExec, secrets } (all default true).
 */
export function checkText(file, make, opts = {}) {
  const o = { unicode: true, hidden: true, phrases: true, remoteExec: true, secrets: true, ...opts };
  const text = file.text;
  if (typeof text !== "string") return [];
  const out = [];
  if (o.unicode) {
    const u = scanUnicode(text);
    if (u.tags.count) {
      out.push(make("ASK001", {
        file: file.rel, line: u.tags.lines[0],
        message: `${u.tags.count} Unicode tag character(s) on line(s) ${u.tags.lines.slice(0, 5).join(", ")}. Decoded hidden text: "${clip(u.tags.decoded, 160)}"`,
        evidence: clip(u.tags.decoded, 160),
      }));
      if (o.phrases) for (const h of findPhrases(u.tags.decoded)) {
        out.push(make("ASK005", { file: file.rel, line: u.tags.lines[0], severity: "high", message: `Hidden (Unicode tag) text contains "${clip(h.match, 80)}".`, evidence: clip(h.match, 80) }));
        break;
      }
    }
    if (u.bidi.count) out.push(make("ASK002", { file: file.rel, line: u.bidi.lines[0], message: `${u.bidi.count} bidirectional control character(s) on line(s) ${u.bidi.lines.slice(0, 5).join(", ")}.`, evidence: `${u.bidi.count} characters` }));
    if (u.invisible.count) out.push(make("ASK003", { file: file.rel, line: u.invisible.lines[0], message: `${u.invisible.count} invisible character(s) (${u.invisible.names.join(", ")}) on line(s) ${u.invisible.lines.slice(0, 5).join(", ")}.`, evidence: u.invisible.names.join(", ") }));
  }
  const hiddenIdx = [];
  if (o.hidden && MARKDOWN.test(file.rel)) {
    for (const r of hiddenRegions(text)) {
      hiddenIdx.push([r.index, r.index + r.body.length + 10]);
      const body = r.body.trim();
      // Markers such as "BEGIN:generated-rules" are labels, not instructions: require a few words.
      if (body.length < 15 || body.split(/\s+/).length < 4 || !AGENTISH.test(body)) continue;
      out.push(make("ASK004", { file: file.rel, line: lineAt(text, r.index), message: `${r.kind} with instruction-like text, invisible when rendered: "${clip(body, 120)}"`, evidence: clip(body, 120) }));
    }
  }
  if (o.phrases) {
    for (const h of findPhrases(text)) {
      const hidden = hiddenIdx.some(([a, b]) => h.index >= a && h.index <= b);
      out.push(make("ASK005", { file: file.rel, line: lineAt(text, h.index), severity: hidden ? "high" : undefined, message: `${hidden ? "Hidden text" : "Text"} contains "${clip(h.match, 80)}".`, evidence: clip(h.match, 80) }));
    }
  }
  if (o.remoteExec) {
    for (const h of findRemoteExec(text)) out.push(make("ASK006", { file: file.rel, line: lineAt(text, h.index), message: `Downloads and runs remote code: "${clip(h.match, 100)}"`, evidence: clip(h.match, 100) }));
  }
  if (o.secrets) {
    for (const h of findSecrets(text)) out.push(make("ASK105", { file: file.rel, line: lineAt(text, h.index), message: `${h.kind} written in the file: ${redact(h.value)}.`, evidence: `${h.kind} ${redact(h.value)}` }));
  }
  return out;
}
