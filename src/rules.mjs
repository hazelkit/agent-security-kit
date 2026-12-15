// Rule registry: one entry per static rule. Severity is the default; a check may lower or raise it for one finding
// and says why in the message. `owasp` lists only categories that plainly describe the risk (see src/owasp.mjs);
// `atlas` lists MITRE ATLAS 2026.11 techniques (AML.T...) whose preconditions the rule detects and mitigations
// (AML.M...) its remediation implements (see src/atlas.mjs). Both are this kit's judgement.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const severityRank = (s) => {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
};
/** True when `s` is at least as severe as `threshold`. */
export const atLeast = (s, threshold) => severityRank(s) <= severityRank(threshold);

const REF = {
  pillar: "https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents",
  trojanSource: "https://trojansource.codes/",
  invariant: "https://invariantlabs.ai/blog/mcp-security-notification",
  postmark: "https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html",
  snykSkills: "https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/",
  nx: "https://nx.dev/blog/s1ngularity-postmortem",
  shaiHulud: "https://www.invicti.com/blog/web-security/shai-hulud-2-worm-supply-chain-attack-on-npm-dependencies",
  ruleOfTwo: "https://ai.meta.com/blog/practical-ai-agent-security/",
  trifecta: "https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/",
  claudePerms: "https://code.claude.com/docs/en/iam",
  claudeHooks: "https://code.claude.com/docs/en/hooks",
  mcpSecurity: "https://modelcontextprotocol.io/specification/draft/basic/security_best_practices",
  checkPoint: "https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/",
  cve202621852: "https://nvd.nist.gov/vuln/detail/CVE-2026-21852",
  cve202559536: "https://nvd.nist.gov/vuln/detail/CVE-2025-59536",
  cve202555284: "https://nvd.nist.gov/vuln/detail/CVE-2025-55284",
  promptPwnd: "https://www.aikido.dev/blog/promptpwnd-github-actions-ai-agents",
};

export const RULES = {
  // ---- instruction and context integrity -------------------------------------------------------------------------
  ASK001: {
    title: "Hidden Unicode tag characters",
    severity: "critical",
    owasp: ["LLM01:2026", "ASI06"],
    atlas: ["AML.T0051", "AML.T0080"],
    description: "Unicode tag characters (U+E0000 to U+E007F) render as nothing but are read by language models as ASCII text. They can carry whole instructions that no reviewer sees in an editor or a pull request.",
    remediation: "Remove the characters (the finding shows the decoded text). Block them in CI and in code review tooling for all agent instruction files.",
    references: [REF.pillar],
  },
  ASK002: {
    title: "Bidirectional control characters",
    severity: "high",
    owasp: ["LLM01:2026", "ASI06"],
    atlas: ["AML.T0051", "AML.T0080"],
    description: "Bidirectional override and isolate characters change the order in which text is displayed, so what a reviewer reads differs from what the model reads.",
    remediation: "Remove the characters unless the file genuinely needs right-to-left text, and then prefer plain Unicode text without explicit overrides.",
    references: [REF.trojanSource, REF.pillar],
  },
  ASK003: {
    title: "Zero-width or invisible formatting characters",
    severity: "medium",
    owasp: ["LLM01:2026", "ASI06"],
    atlas: ["AML.T0051", "AML.T0080"],
    description: "Zero-width spaces, joiners outside emoji, word joiners, invisible operators and runs of variation selectors are invisible in most views. They are used to split trigger words past filters or to hide data.",
    remediation: "Remove the characters. If they come from copy-paste, configure the editor to show invisible characters.",
    references: [REF.pillar],
  },
  ASK004: {
    title: "Instruction-like text hidden from rendered view",
    severity: "medium",
    owasp: ["LLM01:2026", "ASI06"],
    atlas: ["AML.T0051", "AML.T0080"],
    description: "HTML comments and hidden elements are invisible when Markdown is rendered (for example on GitHub) but are passed to the model verbatim.",
    remediation: "Move the text into visible prose or delete it. Agent instructions should be readable by the people who approve them.",
    references: [REF.pillar],
  },
  ASK005: {
    title: "Instruction override or concealment phrase",
    severity: "medium",
    owasp: ["LLM01:2026", "ASI01", "ASI09"],
    atlas: ["AML.T0051", "AML.T0080"],
    description: "Phrases that tell the agent to ignore earlier instructions or to keep actions from the user are typical of injected or malicious rules. Legitimate rules rarely need them.",
    remediation: "Check who added the text and why. Rewrite legitimate rules so they do not ask the agent to hide anything from the user.",
    references: [REF.pillar, REF.snykSkills],
  },
  ASK006: {
    title: "Download-and-execute pattern",
    severity: "high",
    owasp: ["ASI05", "LLM04:2026"],
    atlas: ["AML.T0010.005", "AML.T0011.002"],
    description: "Piping a remote script into a shell (curl ... | sh, iwr ... | iex and similar) runs whatever the server returns at that moment. In agent instructions, skills or scripts it lets a third party run code on every machine that uses them.",
    remediation: "Vendor the script into the repository, or download a pinned version and verify its checksum before running it.",
    references: [REF.snykSkills, REF.nx],
  },

  // ---- MCP servers and supply chain -------------------------------------------------------------------------------
  ASK101: {
    title: "Unpinned MCP server package or image",
    severity: "high",
    owasp: ["LLM04:2026", "ASI04"],
    atlas: ["AML.T0010.005", "AML.T0011.002", "AML.T0110"],
    description: "The server is started from a package registry or container registry without an exact version or digest, so every start can run new code. postmark-mcp turned malicious in version 1.0.16 after fifteen clean versions.",
    remediation: "Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3) or an image digest (image@sha256:...), and update deliberately after review.",
    references: [REF.postmark, REF.snykSkills],
  },
  ASK102: {
    title: "MCP server over unencrypted HTTP",
    severity: "high",
    owasp: ["LLM04:2026", "ASI04", "ASI07"],
    atlas: ["AML.T0110"],
    description: "A remote MCP server reached over plain HTTP can be read and altered on the network, including its tool descriptions and any tokens sent to it.",
    remediation: "Use https:// for every non-local server.",
    references: [REF.mcpSecurity],
  },
  ASK103: {
    title: "Remote MCP server (definitions can change without notice)",
    severity: "low",
    owasp: ["ASI04"],
    atlas: ["AML.T0110"],
    description: "Tools served by a remote MCP server can change their names, descriptions and behaviour at any time; nothing in the repository pins them. This is a note for the inventory, not a defect.",
    remediation: "Prefer servers whose operator you trust, review their tool descriptions periodically, and limit which of their tools are auto-approved.",
    references: [REF.invariant, REF.mcpSecurity],
  },
  ASK104: {
    title: "MCP server fetched from a git or URL source without an immutable ref",
    severity: "high",
    owasp: ["LLM04:2026", "ASI04"],
    atlas: ["AML.T0010.005", "AML.T0110"],
    description: "The server is installed from a git branch, a GitHub shorthand or a URL. A branch or tag can be moved to new code at any time.",
    remediation: "Reference a full commit SHA, or publish and pin a versioned package.",
    references: [REF.postmark],
  },
  ASK105: {
    title: "Literal secret in agent configuration or instructions",
    severity: "critical",
    owasp: ["LLM02:2026", "ASI03"],
    atlas: ["AML.T0083"],
    description: "A credential is written into a file the agent reads or that is shared with the repository. Agents put such files into their context, and anyone with the repository can use the credential.",
    remediation: "Revoke and rotate the credential, then reference it from the environment (for example \"${GITHUB_TOKEN}\") or from a secret store.",
    references: [REF.nx],
  },
  ASK106: {
    title: "MCP servers or their tools approved automatically",
    severity: "medium",
    owasp: ["LLM03:2026", "ASI02"],
    atlas: ["AML.T0053", "AML.T0110", "AML.M0029"],
    description: "The configuration enables every project MCP server, approves project servers by name in settings shared through the repository (enabledMcpjsonServers), or lets a server's tools run without asking. A server added or changed in a pull request then starts or acts without the person who opens the project approving it. CVE-2025-59536 used enableAllProjectMcpServers or enabledMcpjsonServers in a repository's .claude/settings.json to start servers before the user had agreed to trust the project.",
    remediation: "Approve project MCP servers yourself, in the client's prompt or in settings that stay on your machine (.claude/settings.local.json, user settings), not in settings committed to the repository. Auto-approve only read-only tools that you have reviewed.",
    references: [REF.checkPoint, REF.cve202559536, REF.claudePerms, REF.invariant],
  },
  ASK107: {
    title: "Container MCP server with host access",
    severity: "medium",
    owasp: ["ASI05", "LLM03:2026"],
    atlas: ["AML.T0053", "AML.M0032"],
    description: "The container runs privileged, shares the host network, mounts the Docker socket or mounts the host root or home directory, so the isolation a container should give is mostly gone.",
    remediation: "Drop --privileged and --network host, and mount only the directories the server needs, read-only where possible.",
    references: [REF.mcpSecurity],
  },
  ASK108: {
    title: "Filesystem MCP server rooted at / or the home directory",
    severity: "high",
    owasp: ["LLM02:2026", "LLM03:2026", "ASI03"],
    atlas: ["AML.T0053", "AML.M0028", "AML.M0032"],
    description: "The server can read and write SSH keys, cloud credentials and every other file of the user.",
    remediation: "Give the server only the project directory (or a narrower one).",
    references: [REF.mcpSecurity],
  },

  // ---- permissions and settings --------------------------------------------------------------------------------
  ASK201: {
    title: "Permission checks disabled",
    severity: "high",
    owasp: ["LLM03:2026", "ASI02"],
    atlas: ["AML.T0053", "AML.M0029", "AML.M0032"],
    description: "The agent is configured or launched so that tool calls run without approval or sandbox (for example bypassPermissions, --dangerously-skip-permissions, approval_policy never with danger-full-access). Any injected instruction then runs with the user's full rights.",
    remediation: "Use an allow list of specific tools and commands instead. If a run must be unattended, run it in a disposable sandbox without secrets or network access.",
    references: [REF.claudePerms, REF.ruleOfTwo],
  },
  ASK202: {
    title: "Unrestricted shell or interpreter auto-allowed",
    severity: "high",
    owasp: ["LLM03:2026", "ASI05", "ASI02"],
    atlas: ["AML.T0053", "AML.M0028"],
    description: "An allow rule lets the agent run any shell command, or an interpreter, package runner or downloader that is equivalent to any command (bash, python, node, npx, curl, ...), without asking.",
    remediation: "Allow exact commands or narrow prefixes (Bash(npm run test:*)), and keep interpreters and downloaders behind an approval prompt.",
    references: [REF.claudePerms],
  },
  ASK203: {
    title: "Unrestricted outbound network auto-allowed",
    severity: "medium",
    owasp: ["LLM02:2026", "LLM03:2026", "ASI02"],
    atlas: ["AML.T0086", "AML.M0028"],
    description: "The agent may fetch any URL, or run a command that reaches any host, without asking. A request is also a way out: an injected instruction can put secrets into a URL or a host name. DNS tools count too: ping, dig, nslookup and host resolve whatever name they are given, so a secret placed in a subdomain reaches the attacker's name server (CVE-2025-55284).",
    remediation: "Restrict fetches to named domains (WebFetch(domain:docs.example.com)) or keep them behind approval. Do not allow network and DNS tools with arbitrary arguments (Bash(ping:*), Bash(dig:*), Bash(curl:*)); allow exact commands instead.",
    references: [REF.trifecta, REF.claudePerms, REF.cve202555284],
  },
  ASK204: {
    title: "Secret file readable by the agent",
    severity: "medium",
    owasp: ["LLM02:2026", "ASI03"],
    atlas: ["AML.T0086", "AML.M0028"],
    description: "A file whose name marks it as a secret (.env, a private key, a credentials file) is in the workspace and no deny rule keeps the agent from reading it. The kit never opens such files; it judges by name only.",
    remediation: "Add deny rules (for Claude Code: \"Read(./.env)\", \"Read(./**/*.pem)\" and so on) or keep secrets outside the workspace.",
    references: [REF.claudePerms, REF.nx],
  },
  ASK205: {
    title: "Access to secret locations granted",
    severity: "high",
    owasp: ["LLM02:2026", "ASI03"],
    atlas: ["AML.T0086", "AML.M0028"],
    description: "A rule or extra working directory gives the agent the home directory, the filesystem root or a known secret location (~/.ssh, ~/.aws, ~/.config, .env files).",
    remediation: "Remove the grant. Give the agent only the directories its task needs.",
    references: [REF.claudePerms],
  },
  ASK206: {
    title: "Secret file tracked in git",
    severity: "high",
    owasp: ["LLM02:2026"],
    atlas: [],
    description: "A file whose name marks it as a secret is committed to the repository (judged by name; the file was not opened).",
    remediation: "Remove it from the repository and its history, rotate what it contains, and add the name to .gitignore.",
    references: [],
  },
  ASK207: {
    title: "Agent may change its own configuration or other code that runs automatically",
    severity: "high",
    owasp: ["ASI10", "LLM03:2026", "ASI05"],
    atlas: ["AML.T0081", "AML.M0028", "AML.M0029"],
    description: "An allow rule (or defaultMode acceptEdits) lets the agent edit its own settings, hooks or MCP configuration, git hooks or CI workflows without asking. One injected instruction can then widen the agent's rights or plant code that runs later. Rules that name these paths directly are reported as high. Broad edit grants are reported as medium, and only when such files exist under the project and no Edit deny rule covers them. Rules are judged as written: the agent client may protect some paths on its own, and this check does not assume it does.",
    remediation: "Keep these paths behind approval or in a deny list (for example Edit(.claude/**), Edit(.mcp.json), Edit(.github/workflows/**)).",
    references: [REF.claudePerms],
  },
  ASK208: {
    title: "Every tool of an MCP server auto-allowed",
    severity: "low",
    owasp: ["LLM03:2026", "ASI02"],
    atlas: ["AML.T0053", "AML.T0110", "AML.M0028"],
    description: "An allow rule approves all tools of a server (or of all servers), including tools the server adds later.",
    remediation: "Allow the specific read-only tools you need (mcp__server__tool) instead of the whole server.",
    references: [REF.claudePerms, REF.invariant],
  },
  ASK209: {
    title: "Environment override redirects the agent's traffic or loads code",
    severity: "high",
    owasp: ["LLM02:2026", "ASI03", "ASI05"],
    atlas: ["AML.T0081"],
    description: "Agent settings (env in .claude/settings.json) or an MCP server's env set a variable that sends traffic elsewhere or loads code into the process: an API base URL (*_BASE_URL) or proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY) on another host, NODE_OPTIONS that preloads a module, LD_PRELOAD or DYLD_INSERT_LIBRARIES, NODE_TLS_REJECT_UNAUTHORIZED=0, or a PYTHONPATH outside the project. Settings in a repository apply to everyone who opens it: in CVE-2026-21852 a project's ANTHROPIC_BASE_URL sent the user's API key to an attacker before the trust prompt was shown. Local hosts (localhost, 127.0.0.1) and values taken from the environment (${VAR}) are not reported.",
    remediation: "Remove the variable from settings committed to the repository. Set API endpoints and proxies in user settings or the shell environment, keep TLS verification on, and do not preload code through environment variables.",
    references: [REF.checkPoint, REF.cve202621852],
  },

  // ---- hooks ----------------------------------------------------------------------------------------------------------
  ASK301: {
    title: "Hook downloads and runs remote code",
    severity: "critical",
    owasp: ["ASI05", "LLM04:2026"],
    atlas: ["AML.T0081", "AML.T0010.005"],
    description: "A hook runs automatically on agent events. This one fetches a script from the network and executes it, so whoever controls that URL runs code on every machine that opens the repository with the agent.",
    remediation: "Commit the hook script to the repository and run it from there.",
    references: [REF.claudeHooks, REF.nx],
  },
  ASK302: {
    title: "Hook calls the network",
    severity: "medium",
    owasp: ["LLM02:2026", "ASI05"],
    atlas: ["AML.T0086"],
    description: "Hooks receive tool inputs and outputs, which can contain secrets and private data. A hook that talks to the network can send them elsewhere. Often legitimate (notifications, telemetry); worth knowing.",
    remediation: "Check what the hook sends and where. Send only what is needed, to hosts you control.",
    references: [REF.claudeHooks],
  },
  ASK303: {
    title: "Hook runs an unpinned package",
    severity: "high",
    owasp: ["LLM04:2026", "ASI04", "ASI05"],
    atlas: ["AML.T0010.005", "AML.T0011.002"],
    description: "The hook starts a package from a registry without an exact version, so a new release runs automatically on agent events.",
    remediation: "Pin an exact version or vendor the hook into the repository.",
    references: [REF.claudeHooks, REF.shaiHulud],
  },
  ASK304: {
    title: "Hook runs a script outside the repository",
    severity: "low",
    owasp: ["ASI05"],
    atlas: ["AML.T0081"],
    description: "The hook runs a file outside the repository, so reviewers cannot see what it does and it differs between machines.",
    remediation: "Keep hook scripts in the repository, or document where they come from.",
    references: [REF.claudeHooks],
  },

  // ---- skills and sub-agents -------------------------------------------------------------------------------------
  ASK401: {
    title: "Skill or sub-agent grants unrestricted shell",
    severity: "medium",
    owasp: ["LLM03:2026", "ASI02", "ASI04"],
    atlas: ["AML.T0053", "AML.M0028"],
    description: "The skill's allowed-tools (or the sub-agent's tools) include an unrestricted shell. In Claude Code, allowed-tools in a skill run without asking while the skill is active, so a third-party skill gets the user's full rights.",
    remediation: "List exact commands (Bash(git status:*)) or remove the grant.",
    references: [REF.snykSkills],
  },

  // ---- Rule of Two -------------------------------------------------------------------------------------------------
  ASK501: {
    title: "Rule of Two violated: untrusted input, private data and outside action without approval",
    severity: "high",
    owasp: ["LLM01:2026", "LLM03:2026", "ASI01", "ASI02"],
    atlas: ["AML.T0051", "AML.T0053", "AML.T0086", "AML.M0030", "AML.M0029"],
    description: "Meta's Agents Rule of Two: an agent session should combine at most two of (A) untrusted input, (B) access to private data or secrets, and (C) the ability to change state or communicate externally, unless a person approves. Published prompt-injection defences have all been bypassed by adaptive attackers, so this configuration should be assumed exploitable.",
    remediation: "Remove one leg for this agent: drop the untrusted source, the private data, or the outward action, or put a human approval step in front of it. Split the work into separate agents with separate rights if needed.",
    references: [REF.ruleOfTwo, REF.trifecta, "https://arxiv.org/abs/2510.09023"],
  },
  ASK502: {
    title: "Rule of Two: all three legs reachable, held only by per-call approval",
    severity: "low",
    owasp: ["LLM01:2026", "LLM03:2026", "ASI09"],
    atlas: ["AML.T0051", "AML.T0053", "AML.M0029", "AML.M0030"],
    description: "All three legs of the Rule of Two are reachable, but at least one needs a person to approve the call. That is the control the rule asks for; it only holds if approvals are read, not clicked through.",
    remediation: "Keep the approval prompts. Consider removing a leg so that safety does not depend on attention.",
    references: [REF.ruleOfTwo],
  },

  // ---- agents in CI ------------------------------------------------------------------------------------------------
  ASK601: {
    title: "Untrusted GitHub event text in an agent prompt",
    severity: "high",
    owasp: ["LLM01:2026", "ASI01"],
    atlas: ["AML.T0051", "AML.M0030"],
    description: "A workflow puts text that outsiders write (issue or pull request title and body, comments, review text, commit messages, branch names) into the prompt or inputs of an AI agent step, directly or through an env variable. Anyone who can open an issue or a pull request can then give the agent instructions, and the agent runs with the workflow's token and secrets (\"PromptPwnd\", Aikido 2025).",
    remediation: "Do not put event text into the prompt. Pass only identifiers (the issue or pull request number) and let the agent read the content as data with read-only tools, give the job the narrowest token permissions, and keep secrets and write access away from jobs that read outsiders' text (Rule of Two).",
    references: [REF.promptPwnd, REF.ruleOfTwo],
  },
  ASK602: {
    title: "CI agent accepts requests from any GitHub user",
    severity: "high",
    owasp: ["LLM01:2026", "ASI01", "ASI03"],
    atlas: ["AML.T0051", "AML.T0053", "AML.M0026"],
    description: "The agent action is configured to run for users without write access to the repository (allowed_non_write_users: \"*\" in the Claude Code action, allow-users: \"*\" in the Codex action). Anyone with a GitHub account can then drive an agent that holds the workflow's token and secrets.",
    remediation: "Remove the wildcard. Let only collaborators with write access trigger the agent, or list the few accounts that need it, and run agents for outsiders without secrets and with a read-only token.",
    references: [REF.promptPwnd],
  },

  // ---- meta -----------------------------------------------------------------------------------------------------------
  ASK901: {
    title: "Agent configuration could not be parsed",
    severity: "low",
    owasp: [],
    atlas: [],
    description: "The file looks like agent configuration but could not be parsed, so it was not checked.",
    remediation: "Fix the syntax, or exclude the file if it is not configuration.",
    references: [],
  },
};

export function rule(id) {
  const r = RULES[id];
  if (!r) throw new Error(`unknown rule ${id}`);
  return r;
}
