// Small, dependency-free helpers: JSONC, a TOML subset, Markdown frontmatter, globs, line lookup and redaction.

/** Parse JSON with comments and trailing commas (the format of VS Code and Claude settings). Throws on bad input. */
export function parseJsonc(text) {
  let out = "";
  let i = 0;
  const s = String(text).replace(/^﻿/, "");
  while (i < s.length) {
    const c = s[i];
    const n = s[i + 1];
    if (c === '"') {
      let j = i + 1;
      while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
      out += s.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && n === "/") {
      while (i < s.length && s[i] !== "\n") i++;
    } else if (c === "/" && n === "*") {
      const end = s.indexOf("*/", i + 2);
      i = end === -1 ? s.length : end + 2;
    } else {
      out += c;
      i++;
    }
  }
  // Trailing commas: a comma followed only by whitespace before } or ]. Strings were copied verbatim above, so a
  // second pass that skips strings is needed to stay correct.
  let res = "";
  for (let k = 0; k < out.length; k++) {
    const c = out[k];
    if (c === '"') {
      let j = k + 1;
      while (j < out.length && out[j] !== '"') j += out[j] === "\\" ? 2 : 1;
      res += out.slice(k, j + 1);
      k = j;
      continue;
    }
    if (c === ",") {
      let j = k + 1;
      while (j < out.length && /\s/.test(out[j])) j++;
      if (out[j] === "}" || out[j] === "]") continue;
    }
    res += c;
  }
  return JSON.parse(res);
}

// ---- TOML subset ---------------------------------------------------------------------------------------------------
// Enough for agent configuration such as Codex's config.toml: tables, dotted and quoted keys, strings, numbers,
// booleans, arrays (also over several lines) and inline tables. Multi-line strings, dates and arrays of tables are
// not supported; lines using them are skipped and listed in `skipped`.

function tomlKeyPath(src) {
  const parts = [];
  let i = 0;
  const s = src.trim();
  while (i < s.length) {
    while (s[i] === " " || s[i] === "\t") i++;
    if (s[i] === '"' || s[i] === "'") {
      const q = s[i];
      let j = i + 1;
      let v = "";
      while (j < s.length && s[j] !== q) {
        if (q === '"' && s[j] === "\\") { v += s[j + 1]; j += 2; continue; }
        v += s[j++];
      }
      parts.push(v);
      i = j + 1;
    } else {
      let j = i;
      while (j < s.length && s[j] !== ".") j++;
      parts.push(s.slice(i, j).trim());
      i = j;
    }
    while (s[i] === " " || s[i] === "\t") i++;
    if (s[i] === ".") i++;
  }
  return parts.filter((p) => p !== "");
}

function tomlValue(s, pos) {
  // returns [value, nextPos]
  const skipWs = (p) => { while (p < s.length && /[ \t\r\n]/.test(s[p])) p++; return p; };
  const skipWsComments = (p) => {
    for (;;) {
      p = skipWs(p);
      if (s[p] === "#") { while (p < s.length && s[p] !== "\n") p++; continue; }
      return p;
    }
  };
  pos = skipWs(pos);
  const c = s[pos];
  if (c === '"') {
    if (s.startsWith('"""', pos)) throw new Error("multi-line strings are not supported");
    let j = pos + 1;
    let v = "";
    while (j < s.length && s[j] !== '"') {
      if (s[j] === "\\") {
        const e = s[j + 1];
        const map = { n: "\n", t: "\t", r: "\r", '"': '"', "\\": "\\", b: "\b", f: "\f" };
        if (e === "u") { v += String.fromCharCode(parseInt(s.slice(j + 2, j + 6), 16)); j += 6; continue; }
        v += map[e] ?? e;
        j += 2;
        continue;
      }
      v += s[j++];
    }
    return [v, j + 1];
  }
  if (c === "'") {
    if (s.startsWith("'''", pos)) throw new Error("multi-line strings are not supported");
    const end = s.indexOf("'", pos + 1);
    return [s.slice(pos + 1, end), end + 1];
  }
  if (c === "[") {
    const arr = [];
    let p = skipWsComments(pos + 1);
    while (s[p] !== "]") {
      if (p >= s.length) throw new Error("unterminated array");
      const [v, np] = tomlValue(s, p);
      arr.push(v);
      p = skipWsComments(np);
      if (s[p] === ",") p = skipWsComments(p + 1);
    }
    return [arr, p + 1];
  }
  if (c === "{") {
    const obj = {};
    let p = skipWs(pos + 1);
    while (s[p] !== "}") {
      if (p >= s.length) throw new Error("unterminated inline table");
      const eq = s.indexOf("=", p);
      const keys = tomlKeyPath(s.slice(p, eq));
      const [v, np] = tomlValue(s, eq + 1);
      setPath(obj, keys, v);
      p = skipWs(np);
      if (s[p] === ",") p = skipWs(p + 1);
    }
    return [obj, p + 1];
  }
  const m = /^(true|false|[+-]?\d[\d_]*(\.\d+)?([eE][+-]?\d+)?)/.exec(s.slice(pos));
  if (!m) throw new Error(`unsupported value near "${s.slice(pos, pos + 20)}"`);
  const raw = m[1];
  const v = raw === "true" ? true : raw === "false" ? false : Number(raw.replace(/_/g, ""));
  return [v, pos + raw.length];
}

function setPath(obj, keys, value) {
  let o = obj;
  for (const k of keys.slice(0, -1)) {
    if (typeof o[k] !== "object" || o[k] === null || Array.isArray(o[k])) o[k] = {};
    o = o[k];
  }
  o[keys[keys.length - 1]] = value;
}

/** Parse the TOML subset described above. Returns { value, skipped: [{ line, reason }] }. */
export function parseTomlSubset(text) {
  const s = String(text).replace(/\r\n/g, "\n");
  const root = {};
  let table = [];
  const skipped = [];
  let pos = 0;
  let line = 1;
  const lineAt = (p) => s.slice(0, p).split("\n").length;
  while (pos < s.length) {
    const nl = s.indexOf("\n", pos);
    const end = nl === -1 ? s.length : nl;
    const raw = s.slice(pos, end);
    const t = raw.trim();
    line = lineAt(pos);
    if (!t || t.startsWith("#")) { pos = end + 1; continue; }
    if (t.startsWith("[[")) { skipped.push({ line, reason: "arrays of tables are not supported" }); table = null; pos = end + 1; continue; }
    if (t.startsWith("[")) {
      const close = t.lastIndexOf("]");
      table = tomlKeyPath(t.slice(1, close));
      pos = end + 1;
      continue;
    }
    const eq = raw.indexOf("=");
    if (eq === -1 || table === null) { pos = end + 1; continue; }
    try {
      const keys = tomlKeyPath(raw.slice(0, eq));
      const [v, np] = tomlValue(s, pos + eq + 1);
      setPath(root, [...table, ...keys], v);
      const nl2 = s.indexOf("\n", np);
      pos = nl2 === -1 ? s.length : nl2 + 1;
    } catch (e) {
      skipped.push({ line, reason: e.message });
      pos = end + 1;
    }
  }
  return { value: root, skipped };
}

// ---- Markdown frontmatter (YAML subset) ---------------------------------------------------------------------------
/**
 * Read `---` frontmatter: `key: value` pairs, `key: [a, b]` and `key:` followed by `- item` lines. Values are strings
 * (quotes removed) or string arrays. Returns { data, bodyStart } where bodyStart is the 1-based line after the block.
 */
export function parseFrontmatter(text) {
  const lines = String(text).replace(/^﻿/, "").split(/\r?\n/);
  if (lines[0]?.trim() !== "---") return { data: {}, bodyStart: 1 };
  const data = {};
  let key = null;
  for (let i = 1; i < lines.length; i++) {
    const l = lines[i];
    if (l.trim() === "---") return { data, bodyStart: i + 2 };
    const item = /^\s*-\s+(.*)$/.exec(l);
    if (item && key) {
      if (!Array.isArray(data[key])) data[key] = [];
      data[key].push(unquote(item[1]));
      continue;
    }
    const kv = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(l);
    if (kv) {
      key = kv[1];
      const v = kv[2].trim();
      if (v.startsWith("[") && v.endsWith("]")) data[key] = v.slice(1, -1).split(",").map((x) => unquote(x.trim())).filter(Boolean);
      else data[key] = v === "" ? [] : unquote(v);
    }
  }
  return { data: {}, bodyStart: 1 }; // unterminated: treat as no frontmatter
}
const unquote = (v) => v.replace(/^(["'])(.*)\1$/, "$2");

// ---- globs --------------------------------------------------------------------------------------------------------
/** Convert a glob (`**`, `*`, `?`) to a RegExp matched against a POSIX relative path. */
export function globToRegExp(glob) {
  let re = "";
  const g = String(glob).replace(/^\.\//, "");
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === "*") {
      if (g[i + 1] === "*") {
        const slash = g[i + 2] === "/";
        re += slash ? "(?:.*/)?" : ".*";
        i += slash ? 2 : 1;
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}
/** True when `relPath` matches the glob, or lies inside a directory the glob names. */
export function globMatch(glob, relPath) {
  const g = String(glob).replace(/\/$/, "");
  return globToRegExp(g).test(relPath) || globToRegExp(`${g}/**`).test(relPath);
}

// ---- text helpers ---------------------------------------------------------------------------------------------------
/** 1-based line number of character offset `index` in `text`. */
export function lineAt(text, index) {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}
/** 1-based line of the first occurrence of `needle` (string) in `text`, or 1. */
export function lineOf(text, needle) {
  if (!needle) return 1;
  const i = String(text).indexOf(needle);
  return i === -1 ? 1 : lineAt(text, i);
}
/** Shorten a snippet for display. */
export function clip(s, max = 120) {
  const t = String(s).replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}
/** Redact a secret value: keep the first 4 characters and the length. Never print secret values in full. */
export function redact(value) {
  const v = String(value);
  return `${v.slice(0, Math.min(4, Math.floor(v.length / 4)))}… (${v.length} chars, redacted)`;
}

/** Split a shell-like command line into words (handles quotes; no expansion). */
export function shellSplit(cmd) {
  const out = [];
  let cur = "";
  let q = null;
  let has = false;
  const s = String(cmd);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
      else if (c === "\\" && q === '"' && i + 1 < s.length) cur += s[++i];
      else cur += c;
      continue;
    }
    if (c === "'" || c === '"') { q = c; has = true; continue; }
    if (c === "\\" && i + 1 < s.length) { cur += s[++i]; has = true; continue; }
    if (/\s/.test(c)) { if (cur || has) out.push(cur); cur = ""; has = false; continue; }
    cur += c;
    has = true;
  }
  if (cur || has) out.push(cur);
  return out;
}
