#!/usr/bin/env bash
# =============================================================================
# Trigger a Live Brute-Force Attack Burst (60 events in ~10s) for Demo
# Usage: ./scripts/demo_attack.sh [TARGET_IP]
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_IP="${1:-203.0.113.99}"

echo "=== Launching Live Brute-Force Attack Simulation ==="
echo "Target IP : $TARGET_IP"
echo "Payload   : 60 Brute-Force events @ 10 EPS (~6 seconds)"
echo "Expected  : Spark detects >20/min -> HBase status becomes BLOCKED (<15s)"
echo ""

"$PROJECT_DIR/.venv/bin/python" "$PROJECT_DIR/ingestion/producer.py" \
  --mode burst \
  --burst-ip "$TARGET_IP" \
  --burst-count 60 \
  --rate 10
