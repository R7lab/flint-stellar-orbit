#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR/agent-demo"

if [[ ! -d node_modules ]]; then
  echo "Installing agent-demo dependencies..."
  npm install --no-audit --no-fund
fi

echo "Running Flint Orbit x402 + Stellar Testnet AgentVault demo..."
npm run demo
