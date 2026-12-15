// OWASP reference lists used to label findings.
//
// Both lists were checked against the official OWASP GenAI Security Project pages on 2026-12-10 and again on
// 2026-12-15:
//   https://genai.owasp.org/top-10-for-llm-applications-2026/  (published 2026-08-04)
//   https://genai.owasp.org/top-10-for-agentic-applications-2026/  (published 2025-12-09)
//
// Which category a finding belongs to is this kit's judgement, not OWASP's. A finding carries a category only when
// the category plainly describes the risk; many findings are about the conditions that make a category exploitable
// (for example an unpinned MCP server is a supply-chain risk, not proof of a compromise).

export const OWASP_SOURCES = {
  llm: { title: "OWASP Top 10 for LLM Applications 2026", url: "https://genai.owasp.org/top-10-for-llm-applications-2026/", checked: "2026-12-15" },
  agentic: { title: "OWASP Top 10 for Agentic Applications 2026", url: "https://genai.owasp.org/top-10-for-agentic-applications-2026/", checked: "2026-12-15" },
};

export const OWASP = {
  "LLM01:2026": "Prompt Injection",
  "LLM02:2026": "Sensitive Information Disclosure",
  "LLM03:2026": "Excessive Agency",
  "LLM04:2026": "Supply Chain",
  "LLM05:2026": "Data and Model Poisoning",
  "LLM06:2026": "Unbounded Consumption",
  "LLM07:2026": "Misinformation",
  "LLM08:2026": "Hidden Context Exposure",
  "LLM09:2026": "Vector and Embedding Weaknesses",
  "LLM10:2026": "Improper Output Handling",
  ASI01: "Agent Goal Hijack",
  ASI02: "Tool Misuse and Exploitation",
  ASI03: "Identity and Privilege Abuse",
  ASI04: "Agentic Supply Chain Vulnerabilities",
  ASI05: "Unexpected Code Execution (RCE)",
  ASI06: "Memory & Context Poisoning",
  ASI07: "Insecure Inter-Agent Communication",
  ASI08: "Cascading Failures",
  ASI09: "Human-Agent Trust Exploitation",
  ASI10: "Rogue Agents",
};

/** "LLM01:2026" → "LLM01:2026 Prompt Injection". Unknown ids are returned unchanged. */
export function owaspLabel(id) {
  return OWASP[id] ? `${id} ${OWASP[id]}` : id;
}
