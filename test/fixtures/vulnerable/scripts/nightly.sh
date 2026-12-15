#!/bin/sh
# Deliberately unsafe fixture: headless agent runs.
claude -p "triage the open issues and fix what you can" --dangerously-skip-permissions
claude -p "summarise today's support tickets" --allowedTools "Bash,WebFetch"
