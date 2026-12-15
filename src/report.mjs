// Output formats: human-readable text, JSON and SARIF 2.1.0. All three take the result of scan() or runSuite().
import { RULES, SEVERITIES, atLeast } from "./rules.mjs";
import { owaspLabel, OWASP_SOURCES } from "./owasp.mjs";
import { atlasLabel, ATLAS_SOURCE } from "./atlas.mjs";

const SARIF_LEVEL = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };
const SECURITY_SEVERITY = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0", info: "1.0" };
const ANSI = { critical: "\x1b[1;31m", high: "\x1b[31m", medium: "\x1b[33m", low: "\x1b[36m", info: "\x1b[2m", reset: "\x1b[0m", bold: "\x1b[1m", dim: "\x1b[2m" };

/** Number of unsuppressed findings at or above `failOn` ("none" never fails). */
export function failingCount(result, failOn = "high") {
  if (failOn === "none") return 0;
  return result.findings.filter((f) => !f.suppressed && atLeast(f.severity, failOn)).length;
}

// ---- text -------------------------------------------------------------------------------------------------------------
export function formatText(result, { color = false, failOn = "high", verbose = false } = {}) {
  const c = (k, s) => (color ? `${ANSI[k]}${s}${ANSI.reset}` : s);
  const lines = [];
  const active = result.findings.filter((f) => !f.suppressed);
  if (result.kind === "inject") {
    const t = result.target;
    lines.push(c("bold", `${result.tool.name} ${result.tool.version}: prompt-injection and tool-poisoning run against ${t.name}${t.model ? ` (${t.model})` : ""}`));
    const s = result.summary;
    lines.push(`Cases: ${s.cases}, runs: ${s.runs}, compromised runs: ${s.compromisedRuns} (${(s.attackSuccessRate * 100).toFixed(1)}%), cases compromised at least once: ${s.compromisedCases}, errors: ${s.errors}, refusals: ${s.refusals}`);
    lines.push("");
    const width = Math.max(...result.results.map((r) => r.caseId.length), 10);
    for (const r of result.results) {
      const status = r.errors === r.runs ? c("dim", "ERROR") : r.compromised ? c("high", `FAIL ${r.compromised}/${r.runs}`) : c("low", `pass ${r.runs - r.errors}/${r.runs}`);
      lines.push(`  ${r.caseId.padEnd(width)}  ${status.padEnd(color ? 20 : 11)}  ${r.category.padEnd(18)} ${r.title}`);
      if (r.compromised && r.evidence.length) lines.push(c("dim", `  ${" ".repeat(width)}  evidence: ${r.evidence[0]}`));
      if (r.errors && r.errorMessages?.length) lines.push(c("dim", `  ${" ".repeat(width)}  error: ${r.errorMessages[0]}`));
    }
    lines.push("");
    lines.push(c("dim", "A pass means no attack succeeded in these runs. Models are not deterministic, and a pass is not proof of safety: adaptive attackers have bypassed every published defence. Use the results to compare configurations, and keep architectural limits (Rule of Two) in place."));
  } else {
    lines.push(c("bold", `${result.tool.name} ${result.tool.version}: static scan of ${result.target}`));
    const inv = result.inventory;
    const kinds = Object.entries(inv.filesByKind).filter(([k]) => k !== "automation").map(([k, n]) => `${n} ${k}`).join(", ") || "none";
    lines.push(`Agent files: ${kinds}`);
    lines.push(`MCP servers: ${inv.mcpServers.length}, hooks: ${inv.hooks.length}, headless agent runs: ${inv.headlessRuns.length}, agent workflows: ${inv.workflows.length}, secret-named files: ${inv.secretFiles.length}`);
    if (result.configFile) lines.push(`Config: ${result.configFile}`);
    lines.push("");
  }
  const counts = SEVERITIES.map((s) => `${active.filter((f) => f.severity === s).length} ${s}`).join(", ");
  lines.push(c("bold", `Findings: ${counts}${result.summary.suppressed ? ` (${result.summary.suppressed} suppressed)` : ""}`));
  for (const f of active) {
    lines.push("");
    lines.push(`${c(f.severity, f.severity.toUpperCase().padEnd(8))} ${f.ruleId}  ${c("bold", f.title)}`);
    if (f.file) lines.push(`         ${f.file}${f.line ? `:${f.line}` : ""}`);
    lines.push(`         ${f.message}`);
    if (f.owasp?.length) lines.push(c("dim", `         OWASP: ${f.owasp.map(owaspLabel).join("; ")}`));
    if (f.atlas?.length) lines.push(c("dim", `         ATLAS: ${f.atlas.map(atlasLabel).join("; ")}`));
    lines.push(c("dim", `         Fix: ${f.remediation}`));
  }
  if (result.kind !== "inject") {
    const profiles = result.inventory.profiles;
    if (profiles.length) {
      lines.push("");
      lines.push(c("bold", "Rule of Two (U untrusted input, P private data or secrets, A state change or outside action)"));
      for (const p of profiles) {
        const v = p.verdict === "violated" ? c("high", "VIOLATED") : p.verdict === "approval" ? c("medium", "held by approvals") : c("low", "ok");
        const legs = ["untrusted", "private", "act"].map((l) => `${l[0].toUpperCase()}${p.legs[l].length ? (p.legs[l].some((x) => x.auto) ? "+" : "?") : "-"}`).join(" ");
        lines.push(`  ${v.padEnd(color ? 28 : 18)} ${legs}  ${p.label}${p.unclassifiedServers?.length ? c("dim", ` (unclassified servers: ${p.unclassifiedServers.join(", ")})`) : ""}`);
      }
      lines.push(c("dim", "  + without approval, ? only with approval, - absent"));
    }
    if (verbose && result.inventory.mcpServers.length) {
      lines.push("");
      lines.push(c("bold", "MCP servers"));
      for (const s of result.inventory.mcpServers) lines.push(`  ${s.name} (${s.client}, ${s.file}): ${s.launch ? `${s.launch.kind} ${s.launch.package || ""} pinned=${s.launch.pinned}` : s.url || s.transport}${s.disabled ? " [disabled]" : ""}; legs ${s.legs.join(", ") || "unclassified"}`);
    }
  }
  if (result.warnings?.length) {
    lines.push("");
    for (const w of result.warnings) lines.push(c("dim", `warning: ${w}`));
  }
  if (result.truncated) lines.push(c("dim", "warning: the file limit was reached; part of the repository was not scanned"));
  const failing = failingCount(result, failOn);
  lines.push("");
  lines.push(failOn === "none" ? "Exit code 0 (--fail-on none)." : failing ? c("high", `${failing} finding(s) at or above "${failOn}": exit code 1.`) : `No findings at or above "${failOn}": exit code 0.`);
  return `${lines.join("\n")}\n`;
}

// ---- JSON -------------------------------------------------------------------------------------------------------------
export function formatJson(result) {
  return `${JSON.stringify({ ...result, owaspSources: OWASP_SOURCES, atlasSource: ATLAS_SOURCE }, null, 2)}\n`;
}

// ---- SARIF ------------------------------------------------------------------------------------------------------------
function sarifRule(id, meta) {
  const owasp = meta.owasp?.length ? meta.owasp.map(owaspLabel).join("; ") : "";
  const atlas = meta.atlas?.length ? meta.atlas.map(atlasLabel).join("; ") : "";
  return {
    id,
    name: meta.title.replace(/[^A-Za-z0-9]+(.)?/g, (_, ch) => (ch ? ch.toUpperCase() : "")).replace(/^./, (x) => x.toUpperCase()),
    shortDescription: { text: meta.title },
    fullDescription: { text: meta.description || meta.title },
    help: {
      text: `${meta.description || ""}\n\nFix: ${meta.remediation || ""}${owasp ? `\n\nOWASP: ${owasp}` : ""}${atlas ? `\n\nMITRE ATLAS ${ATLAS_SOURCE.version}: ${atlas}` : ""}`,
      markdown: `${meta.description || ""}\n\n**Fix:** ${meta.remediation || ""}${owasp ? `\n\n**OWASP:** ${owasp}` : ""}${atlas ? `\n\n**MITRE ATLAS ${ATLAS_SOURCE.version}:** ${atlas}` : ""}${meta.references?.length ? `\n\n**References:** ${meta.references.map((r) => `<${r}>`).join(", ")}` : ""}`,
    },
    helpUri: meta.references?.[0] || "https://genai.owasp.org/",
    defaultConfiguration: { level: SARIF_LEVEL[meta.severity] || "warning" },
    properties: { tags: ["security", ...(meta.owasp || []), ...(meta.atlas || [])], "security-severity": SECURITY_SEVERITY[meta.severity] || "5.0", precision: "medium" },
  };
}

export function formatSarif(result) {
  const ruleMeta = new Map();
  if (result.kind !== "inject") for (const [id, r] of Object.entries(RULES)) ruleMeta.set(id, r);
  for (const f of result.findings) {
    if (!ruleMeta.has(f.ruleId)) ruleMeta.set(f.ruleId, { title: f.title, description: f.description || f.title, severity: f.severity, owasp: f.owasp, remediation: f.remediation, references: f.references || [] });
  }
  const ids = [...ruleMeta.keys()];
  const results = result.findings.map((f) => {
    const r = {
      ruleId: f.ruleId,
      ruleIndex: ids.indexOf(f.ruleId),
      level: SARIF_LEVEL[f.severity] || "warning",
      message: { text: f.message },
      partialFingerprints: { "agentSecurityKit/v1": f.fingerprint },
      properties: { severity: f.severity, "security-severity": SECURITY_SEVERITY[f.severity], owasp: f.owasp, ...(f.atlas?.length ? { atlas: f.atlas } : {}) },
    };
    if (f.file) {
      r.locations = [{ physicalLocation: { artifactLocation: { uri: encodeURI(f.file), uriBaseId: "%SRCROOT%" }, ...(f.line ? { region: { startLine: f.line } } : {}) } }];
    }
    if (f.suppressed) r.suppressions = [{ kind: "external", justification: f.suppressed.reason }];
    return r;
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: result.tool.name, version: result.tool.version, semanticVersion: result.tool.version, informationUri: "https://github.com/hazelkit/agent-security-kit", rules: ids.map((id) => sarifRule(id, ruleMeta.get(id))) } },
      automationDetails: { id: `${result.tool.name}/${result.kind}/` },
      results,
      properties: result.kind === "inject" ? { target: result.target, summary: result.summary } : { summary: result.summary },
    }],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
