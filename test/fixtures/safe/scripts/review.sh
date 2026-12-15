#!/bin/sh
# Fixture: a headless review that may only read.
claude -p "review the diff in this branch" --allowedTools "Read,Grep,Glob"
