#!/usr/bin/env bash
# This coordinator is trusted control code, not copied from a product PR.
set -euo pipefail
export PYTHONPATH=/control PYTHONDONTWRITEBYTECODE=1
/usr/bin/python3 -m control.isolation
if [[ "$CONTROL_MODE" == forced || "$CONTROL_MODE" == os-forced || "$CONTROL_MODE" == os-normal ]]; then
  exec /usr/bin/python3 -m control.timeout_probe
fi
if [[ "$CONTROL_MODE" != normal ]]; then exit 73; fi
# Candidate server does not inherit the trusted test-release stdin pipe.
node server.mjs </dev/null &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
IFS= read -r -n 1 release
if [[ "$release" != 1 ]]; then exit 74; fi
node /work/node_modules/@playwright/test/cli.js test --config /work/playwright.config.mjs </dev/null
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
trap - EXIT
