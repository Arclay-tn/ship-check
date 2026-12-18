#!/usr/bin/env bash
# Local mirror of .github/workflows/ci.yml. Pass = merge evidence when GitHub minutes run out.
set -euo pipefail
cd "$(dirname "$0")/.."
node --version
npm test
node bin/ship-check.mjs --help > /dev/null
echo "ci-local: OK"
