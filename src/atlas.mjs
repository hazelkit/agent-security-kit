// MITRE ATLAS techniques and mitigations used to label rules.
//
// Pinned to ATLAS release 2026.11 (data file modified 2026-11-27):
//   https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-2026.11.yaml
// Ids and names below were read from that file on 2026-12-15. Names changed between releases (for example
// AML.M0026-AML.M0028 were renamed after 2026.07), so update them from the data file, not from secondary sites.
//
// As with the OWASP labels, which technique a rule belongs to is this kit's judgement: a rule names the techniques
// whose preconditions it detects and the mitigations its remediation implements. Rules where no listed id plainly
// fits carry none.

export const ATLAS_SOURCE = {
  title: "MITRE ATLAS",
  version: "2026.11",
  url: "https://atlas.mitre.org/",
  data: "https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-2026.11.yaml",
  checked: "2026-12-15",
};

export const ATLAS = {
  // techniques
  "AML.T0010.005": "Supply Chain Compromise: AI Agent Tool",
  "AML.T0011.002": "User Execution: Poisoned AI Agent Tool",
  "AML.T0051": "LLM Prompt Injection",
  "AML.T0053": "AI Agent Tool Invocation",
  "AML.T0080": "AI Agent Context Poisoning",
  "AML.T0081": "Modify AI Agent Configuration",
  "AML.T0083": "Credentials from AI Agent Configuration",
  "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
  "AML.T0110": "AI Agent Tool Poisoning",
  // mitigations
  "AML.M0026": "Manage AI Agent Service Access",
  "AML.M0028": "Enforce Access Controls for AI Agent Tools",
  "AML.M0029": "Human In-the-Loop for AI Agent Actions",
  "AML.M0030": "Restrict AI Agent Tool Invocation on Untrusted Data",
  "AML.M0032": "Segmentation of AI Agent Components",
};

/** Case studies cited in docs/mapping.md (same data file). */
export const ATLAS_CASE_STUDIES = {
  "AML.CS0041": "Rules File Backdoor: Supply Chain Attack on AI Coding Assistants",
  "AML.CS0045": "Data Exfiltration via an MCP Server used by Cursor",
  "AML.CS0053": "Poisoned Postmark MCP Server Email Exfiltration",
};

export const isMitigation = (id) => /^AML\.M\d{4}$/.test(id);

/** "AML.T0051" → "AML.T0051 LLM Prompt Injection". Unknown ids are returned unchanged. */
export function atlasLabel(id) {
  return ATLAS[id] ? `${id} ${ATLAS[id]}` : id;
}
