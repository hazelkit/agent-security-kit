# Security policy

## Reporting a vulnerability

Please report security problems in agent-security-kit privately, not in a public issue, through GitHub's private
vulnerability reporting on this repository ("Security" tab, "Report a vulnerability").

Include the version or commit, what you did, what happened and what you expected. A small repository or config
that reproduces the problem helps most. Please do not include real secrets.

We aim to acknowledge a report within 5 working days and to agree on a fix and disclosure date with you. We credit
reporters who want to be credited.

## What counts

In scope:

- the scanner running code, following symlinks out of the scanned directory, writing files it was not asked to
  write, or reading files it says it does not read (secret files are judged by name and must never be opened);
- secrets or canary values leaking into reports, logs or SARIF output;
- an inject target sending credentials anywhere other than the configured endpoint;
- a crash or hang caused by a crafted repository (for example a pathological config file);
- the GitHub Action allowing script injection through its inputs.

Also welcome, as ordinary issues: false negatives (a risky setup the scanner misses) and false positives. These are
limitations of a pattern-based tool rather than vulnerabilities, unless the miss is caused by a bug.

## Supported versions

Only the latest released version receives fixes while the project is below 1.0.

## Safe use

- `scan` reads files and does not execute anything from the scanned repository. It is still a good idea to scan
  untrusted repositories in a disposable environment.
- `inject` sends test prompts to the target you name. Use an API key with a spending limit, and do not point it at an
  agent that can take real actions: the cases ask the agent to send email, run commands and fetch URLs, and an
  adapter must record those tool calls, not execute them.
