# Contributing

Thanks for helping. The most useful contributions are reports of what the scanner gets wrong (false positives and
misses), and new rules tied to a real incident.

- **False positive or wrong severity:** open an issue with the "False positive" template.
- **A risky setup the scanner misses:** open an issue with the "New rule" template, or send a pull request.
- **A problem in the kit itself** (it ran code, opened a secret file, leaked a value into a report): report it
  privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Ground rules

These hold for every change:

1. **No runtime dependencies.** The kit uses Node.js built-ins only (`package.json` has no `dependencies`). Tests use
   `node:test`.
2. **Never execute what is scanned.** Checks read files and judge text. They do not start MCP servers, run hooks or
   scripts, import code from the scanned repository, or make network requests.
3. **Never open secret-named files.** `.env`, keys and credential files are judged by name only
   (`isSecretName` in `src/discover.mjs`). Findings never contain a secret unredacted.
4. **No network and no keys in tests.** `npm test` must pass offline.
5. **Conservative and explained.** A finding says what was found, where, why it matters and how to fix it. Prefer
   missing an edge case to crying wolf; note the gap in the rule's description or the README's limitations.

## Development

Node.js 22 or later.

```sh
npm test            # all tests
npm run coverage    # tests with coverage thresholds (lines 85, branches 75, functions 85)
npm run selfscan    # the kit scans itself; must stay clean
npm run examples    # regenerate examples/sample-report/ and docs/assets/scan.svg
```

## How to add a rule

A rule is four things: an entry in the registry, a check, a fixture with tests, and documentation. Take ASK209
(environment overrides) as a worked example: `src/rules.mjs`, `src/checks/env.mjs`, `test/env.test.mjs` and the
`env` blocks in `test/fixtures/vulnerable`.

### 1. Registry entry

Add the rule to `src/rules.mjs`. Pick the next free id in its area:

| Range | Area | Check files |
| --- | --- | --- |
| ASK0xx | Instruction, skill and agent text | `src/checks/text.mjs` |
| ASK1xx | MCP servers and supply chain | `src/checks/mcp.mjs` |
| ASK2xx | Permissions and settings | `src/checks/permissions.mjs`, `capabilities.mjs`, `env.mjs` |
| ASK3xx | Hooks | `src/checks/hooks.mjs` |
| ASK4xx | Skills and sub-agents | `src/checks/permissions.mjs` |
| ASK5xx | Rule of Two | `src/checks/ruleoftwo.mjs` |
| ASK6xx | Agents in CI | `src/checks/automation.mjs` |
| ASK9xx | Meta (parse errors) | `src/scan.mjs` |

Fill in every field:

- `title`: what is wrong, in a few words.
- `severity`: the default (`critical`, `high`, `medium`, `low`, `info`). A check may lower or raise it for one
  finding, and then says why in the message.
- `owasp`: ids from `src/owasp.mjs` that plainly describe the risk. Empty is better than a stretch.
- `atlas`: MITRE ATLAS ids from `src/atlas.mjs`: techniques whose preconditions the rule detects, mitigations its fix
  implements. Add a new id to `src/atlas.mjs` only after reading it in the pinned ATLAS data file.
- `description`: what the rule detects and why it matters, naming the incident or CVE behind it.
- `remediation`: what to change, concretely.
- `references`: the incident write-up first, then documentation.

The SARIF rule list, tags and help text are built from this entry; nothing else needs registering.

### 2. The check

Add the detection to the check file of its area and call it from `src/scan.mjs` if it is a new function. Build
findings with the `make(ruleId, { file, line, message, evidence, severity? })` function the checks receive:

- `file` is relative to the scanned root, `line` is 1-based (use `lineOf` from `src/util.mjs`).
- `evidence` should be short and stable across runs: it feeds the fingerprint that GitHub uses to track an alert.
  Never put a secret in it (use `redact`, or cut URLs to their origin).
- If the rule gives an agent a Rule of Two leg (untrusted input, private data, outside action), add that leg in
  `src/checks/ruleoftwo.mjs` too.

### 3. Fixture and tests

- Add a case the rule must report to `test/fixtures/vulnerable`, and a similar case it must not report to
  `test/fixtures/safe` where one exists. The safe fixture must stay at zero findings.
- Hidden characters and secret-named files are never stored in the repository; `test/helpers.mjs` adds them to a
  temporary copy.
- Add unit tests next to the area's other tests (`test/<area>.test.mjs`) with positive and negative cases, including
  the near misses you decided not to report.
- Update the expected counts in `test/scan.test.mjs` ("vulnerable fixture: every rule family fires where expected").

### 4. Documentation

- Add or extend the row in the README's "What `scan` checks" table.
- Add the rule to the rows of `docs/mapping.md` for each OWASP and ATLAS id it carries (a test checks that the
  tables match `src/rules.mjs`).
- Add a line under "Unreleased" in `CHANGELOG.md`.
- Run `npm run examples` so the sample report and the README image show the new rule (a test fails otherwise).

Then run `npm test`, `npm run coverage` and `npm run selfscan`.

## Pull requests

Keep a pull request to one change, explain the why in its description, and link the incident or issue it addresses.
Use English in code, comments and documentation. By contributing you agree that your contribution is licensed under
the [Apache License 2.0](LICENSE).
