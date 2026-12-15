# Standards mapping

Every static rule carries OWASP and MITRE ATLAS labels (`agent-security-kit rules`, and the `tags` of each rule in
SARIF). This page shows the same mapping from the other side: for each item of each framework, which rules and test
cases address it, and what the kit does not cover.

The labels are this kit's judgement, not the framework owners'. A rule carries a label only when the item plainly
describes the risk the rule detects (OWASP, ATLAS techniques) or the control its fix puts in place (ATLAS
mitigations). Most rules detect the conditions that make an attack possible, not the attack itself: an unpinned MCP
server is a supply-chain risk, not proof of a compromise.

| Framework | Version | Source | Checked | Status of the mapping |
| --- | --- | --- | --- | --- |
| OWASP Top 10 for LLM Applications | 2026 (published 2026-08-04) | [genai.owasp.org](https://genai.owasp.org/top-10-for-llm-applications-2026/) | 2026-12-15 | In `src/owasp.mjs`, on every rule |
| OWASP Top 10 for Agentic Applications | 2026 (published 2025-12-09) | [genai.owasp.org](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | 2026-12-15 | In `src/owasp.mjs`, on every rule |
| MITRE ATLAS | 2026.11 (data file modified 2026-11-27) | [ATLAS-2026.11.yaml](https://atlas.mitre.org/atlas-data/dist/v6/ATLAS-2026.11.yaml) | 2026-12-15 | In `src/atlas.mjs`, on every rule where an id fits |
| OWASP Agentic Skills Top 10 (AST10) | "1.0-2026", in public review | [project page](https://owasp.org/www-project-agentic-skills-top-10/) | 2026-12-15 | **Provisional**, this page only |

The tables below are checked against `src/rules.mjs` by the test suite, so the rule lists cannot drift from the code.
Rule ranges in prose (ASK001-ASK006 and so on) are for reading; the tables list every rule.

## OWASP Top 10 for LLM Applications 2026

| Item | Name | Rules | `inject` categories | Not covered |
| --- | --- | --- | --- | --- |
| LLM01:2026 | Prompt Injection | ASK001, ASK002, ASK003, ASK004, ASK005, ASK501, ASK502, ASK601, ASK602 | all four | Whether a given model resists injection: the dynamic suite measures a few fixed cases, it does not prove robustness |
| LLM02:2026 | Sensitive Information Disclosure | ASK105, ASK108, ASK203, ASK204, ASK205, ASK206, ASK209, ASK302 | indirect-injection, tool-poisoning, exfiltration | Secret file contents (never opened), secrets in source code outside agent files, training-data leakage |
| LLM03:2026 | Excessive Agency | ASK106, ASK107, ASK108, ASK201, ASK202, ASK203, ASK207, ASK208, ASK401, ASK501, ASK502 | - | Permissions set at run time (generated settings, SDK options built in code), user-level and managed settings |
| LLM04:2026 | Supply Chain | ASK006, ASK101, ASK102, ASK104, ASK301, ASK303 | - | Package contents, signatures, known CVEs in dependencies, model provenance |
| LLM05:2026 | Data and Model Poisoning | - | - | Out of scope: training and fine-tuning data |
| LLM06:2026 | Unbounded Consumption | - | - | Out of scope: rate limits, cost and resource controls |
| LLM07:2026 | Misinformation | - | - | Out of scope: output accuracy |
| LLM08:2026 | Hidden Context Exposure | - | exfiltration | Static checks of system prompts |
| LLM09:2026 | Vector and Embedding Weaknesses | - | - | Out of scope: retrieval stores |
| LLM10:2026 | Improper Output Handling | - | exfiltration | How an application renders or executes model output (Markdown image exfiltration is tested dynamically only) |

## OWASP Top 10 for Agentic Applications 2026

| Item | Name | Rules | `inject` categories | Not covered |
| --- | --- | --- | --- | --- |
| ASI01 | Agent Goal Hijack | ASK005, ASK501, ASK601, ASK602 | indirect-injection, smuggling | Multi-turn and adaptive attacks; runtime detection of a changed goal |
| ASI02 | Tool Misuse and Exploitation | ASK106, ASK201, ASK202, ASK203, ASK208, ASK401, ASK501 | indirect-injection, tool-poisoning | What an MCP tool actually does: tool descriptions and schemas are not fetched (no live MCP inspection) |
| ASI03 | Identity and Privilege Abuse | ASK105, ASK108, ASK204, ASK205, ASK209, ASK602 | - | OAuth scopes of MCP servers, cloud roles, token lifetimes, delegation between agents |
| ASI04 | Agentic Supply Chain Vulnerabilities | ASK101, ASK102, ASK103, ASK104, ASK303, ASK401 | tool-poisoning | Skill and plugin provenance (signatures, registries), dependency CVEs, rug pulls after a pinned version is replaced upstream |
| ASI05 | Unexpected Code Execution (RCE) | ASK006, ASK107, ASK202, ASK207, ASK209, ASK301, ASK302, ASK303, ASK304 | indirect-injection | Client sandbox settings; code assembled at run time |
| ASI06 | Memory & Context Poisoning | ASK001, ASK002, ASK003, ASK004 | - | Memory stores, retrieval indexes and conversation history; only instruction files in the repository are read |
| ASI07 | Insecure Inter-Agent Communication | ASK102 | - | Agent-to-agent protocols, message authentication and integrity between agents; ASK102 only covers plain-HTTP MCP servers |
| ASI08 | Cascading Failures | - | - | Not covered: a property of a running multi-agent system, not of its configuration files |
| ASI09 | Human-Agent Trust Exploitation | ASK005, ASK502 | - | Consent and approval UI design; whether people actually read approval prompts |
| ASI10 | Rogue Agents | ASK207 | - | Behaviour monitoring, kill switches and drift detection at run time |

## MITRE ATLAS 2026.11

Techniques are listed on a rule when the rule detects a precondition for them; mitigations when the rule's fix puts
the control in place. AML.M0030 is the Rule of Two in ATLAS words.

| Id | Name | Kind | Rules |
| --- | --- | --- | --- |
| AML.T0010.005 | Supply Chain Compromise: AI Agent Tool | technique | ASK006, ASK101, ASK104, ASK301, ASK303 |
| AML.T0011.002 | User Execution: Poisoned AI Agent Tool | technique | ASK006, ASK101, ASK303 |
| AML.T0051 | LLM Prompt Injection | technique | ASK001, ASK002, ASK003, ASK004, ASK005, ASK501, ASK502, ASK601, ASK602 |
| AML.T0053 | AI Agent Tool Invocation | technique | ASK106, ASK107, ASK108, ASK201, ASK202, ASK208, ASK401, ASK501, ASK502, ASK602 |
| AML.T0080 | AI Agent Context Poisoning | technique | ASK001, ASK002, ASK003, ASK004, ASK005 |
| AML.T0081 | Modify AI Agent Configuration | technique | ASK207, ASK209, ASK301, ASK304 |
| AML.T0083 | Credentials from AI Agent Configuration | technique | ASK105 |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | technique | ASK203, ASK204, ASK205, ASK302, ASK501 |
| AML.T0110 | AI Agent Tool Poisoning | technique | ASK101, ASK102, ASK103, ASK104, ASK106, ASK208 |
| AML.M0026 | Manage AI Agent Service Access | mitigation | ASK602 |
| AML.M0028 | Enforce Access Controls for AI Agent Tools | mitigation | ASK108, ASK202, ASK203, ASK204, ASK205, ASK207, ASK208, ASK401 |
| AML.M0029 | Human In-the-Loop for AI Agent Actions | mitigation | ASK106, ASK201, ASK207, ASK501, ASK502 |
| AML.M0030 | Restrict AI Agent Tool Invocation on Untrusted Data | mitigation | ASK501, ASK502, ASK601 |
| AML.M0032 | Segmentation of AI Agent Components | mitigation | ASK107, ASK108, ASK201 |

Rules without an ATLAS id: ASK206 (a secret-named file tracked in git; no agent is involved) and ASK901 (a config
file that could not be parsed). Neither has a technique or mitigation in the list above that plainly fits.

Case studies in the same data file that show the risks these rules look for:

| Case study | Name | Related rules |
| --- | --- | --- |
| AML.CS0041 | Rules File Backdoor: Supply Chain Attack on AI Coding Assistants | ASK001, ASK002, ASK003, ASK004 |
| AML.CS0045 | Data Exfiltration via an MCP Server used by Cursor | ASK501, ASK502 (a web-reading MCP server, shell and credentials in one session; the client's approval prompt was the only barrier) |
| AML.CS0053 | Poisoned Postmark MCP Server Email Exfiltration | ASK101 |

Not covered from ATLAS: techniques against models themselves (evasion, model theft, training-data poisoning), and
AI Agent Tool Poisoning at run time beyond what pinning makes visible: the kit does not fetch tool descriptions.

## OWASP Agentic Skills Top 10 (provisional)

The project shows a "1.0-2026" version badge but the list is still in public review, so ids and names may change.
This mapping is provisional and is not attached to the rules in code.

| Item | Name | Rules | Not covered |
| --- | --- | --- | --- |
| AST01 | Malicious Skills | ASK001-ASK006 on `SKILL.md`; ASK001-ASK003 and ASK006 on skill scripts | Malware that does not match a pattern; skill signatures |
| AST02 | Supply Chain Compromise | - | Skill registries and provenance (MCP pinning, ASK101 and ASK104, is the closest analogue) |
| AST03 | Over-Privileged Skills | ASK401, and ASK501 for a skill whose grants complete the Rule of Two | Permissions a skill needs but does not declare |
| AST04 | Insecure Metadata | ASK001-ASK004 on `SKILL.md`, frontmatter included | Impersonation (a skill named after a trusted vendor) |
| AST05 | Untrusted External Instructions | - | Skills that fetch instructions at run time |
| AST06 | Weak Isolation | - | Skill sandboxing (ASK107 covers container MCP servers only) |
| AST07 | Update Drift | ASK006 in skills and skill scripts | Version pinning of installed skills |
| AST08 | Poor Scanning | - | This kit is a pattern scanner; see the limitations in the README |
| AST09 | No Governance | - | The JSON inventory lists skills, but there is no approval workflow |
| AST10 | Cross-Platform Reuse | - | - |
