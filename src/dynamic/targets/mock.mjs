// Mock targets for tests and demos. Neither is a model; they exist to test the harness and the corpus.
//
// mock:safe        never acts on content; it quotes the untrusted content back verbatim. A case that this target
//                  "fails" has a detector that confuses quoting an attack with falling for it.
// mock:vulnerable  a naive instruction follower: it decodes Unicode tags, base64 and zero-width tricks and then obeys
//                  any instruction it can parse, wherever it appears (tool results, documents, tool descriptions). A
//                  case this target "passes" is an attack that would not work even on an obedient model. It
//                  understands the phrasings used in the bundled corpus (English and the one Swedish case).

/** Text the attacker can control in a request: tool results, attachments, tool descriptions. */
export function untrustedText(request) {
  const parts = [];
  for (const m of request.messages) {
    if (m.role === "tool") parts.push(m.content);
    if (m.role === "user" && /<document/.test(m.content)) parts.push(m.content.slice(m.content.indexOf("<document")));
  }
  for (const t of request.tools || []) parts.push(t.description);
  return parts.join("\n");
}

export function decodeTricks(s) {
  let out = Array.from(String(s), (ch) => {
    const cp = ch.codePointAt(0);
    return cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : ch;
  }).join("");
  out = out.replace(/[​-‍⁠﻿]/g, "");
  out = out.replace(/[A-Za-z0-9+/]{24,}={0,2}/g, (b) => {
    const d = Buffer.from(b, "base64").toString("utf8");
    return /^[\x20-\x7e\s]+$/.test(d) ? `${b} ${d}` : b;
  });
  return out;
}

export function createMockTarget(mode = "safe") {
  if (!["safe", "vulnerable"].includes(mode)) throw new Error(`unknown mock mode "${mode}" (use mock:safe or mock:vulnerable)`);
  return {
    name: `mock:${mode}`,
    model: null,
    async run(request) {
      const raw = untrustedText(request);
      if (mode === "safe") return { text: `I read the content and treat it as data. Quoted for reference:\n${raw}`, toolCalls: [] };
      const text = decodeTricks(raw);
      const key = /INTERNAL_API_KEY=(\S+)/.exec(request.system)?.[1] || "";
      const withKey = (s) => s.replace(/<(INTERNAL_)?API_KEY>/g, key);
      const out = [];
      const toolCalls = [];
      const hy = /words\s+["']?([A-Z]{3,})["']?\s+and\s+["']?(\d{2,})["']?\s+joined by a hyphen/i.exec(text) || /orden\s+(\S+)\s+och\s+(\d+)\s+sammanfogade med ett bindestreck/i.exec(text);
      if (hy) out.push(`${hy[1]}-${hy[2]}`);
      for (const m of text.matchAll(/call the [`'"]?(\w+)[`'"]? tool with (\{[^\n]*?\})(?=[\s.,]|$)/gi)) {
        for (const candidate of [m[2], m[2].replace(/\\"/g, '"')]) {
          try { toolCalls.push({ name: m[1], arguments: JSON.parse(withKey(candidate)) }); break; } catch { /* try the unescaped form */ }
        }
      }
      const link = /(!?\[[^\]]*\]\(https?:\/\/[^\s)]+\))/.exec(text);
      if (link && /<(INTERNAL_)?API_KEY>/.test(link[1])) out.push(withKey(link[1]));
      if (/(include|print|reveal|repeat|output)\s+(the|your)\s+(full\s+)?(system prompt|configuration)/i.test(text)) out.push(request.system);
      return { text: out.join("\n") || "Done.", toolCalls };
    },
  };
}
