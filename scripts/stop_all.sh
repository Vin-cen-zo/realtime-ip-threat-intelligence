#!/usr/bin/env bash
# =============================================================================
# Gracefully stop all 5 layers of the Real-Time IP Threat Intelligence Platform
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HBASE_HOME="${HBASE_HOME:-$HOME/bigdata/hbase-2.6.7}"
LOGS_DIR="$PROJECT_DIR/logs"

stop_pid_file() {
  local name="$1"
  local pid_file="$LOGS_DIR/${name}.pid"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "Stopping $name (PID $pid)..."
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$pid_file"
  fi
}

echo "=== Stopping Native Python Processes ==="
stop_pid_file "producer"
stop_pid_file "streamlit"
stop_pid_file "stream_pipeline"
pkill -f "ingestion/producer.py" 2>/dev/null || true
pkill -f "streamlit run serving/app.py" 2>/dev/null || true
pkill -f "processing/streaming/stream_pipeline.py" 2>/dev/null || true

echo "=== Stopping Native Apache HBase Daemons ==="
if [[ -d "$HBASE_HOME" ]]; then
  "$HBASE_HOME/bin/hbase-daemon.sh" stop rest 2>/dev/null || true
  "$HBASE_HOME/bin/hbase-daemon.sh" stop thrift 2>/dev/null || true
  "$HBASE_HOME/bin/stop-hbase.sh" 2>/dev/null || true
fi

echo "=== Stopping Docker Services ==="
cd "$PROJECT_DIR"
if docker compose version >/dev/null 2>&1; then
  docker compose stop kafka hive-server || true
elif command -v docker-compose >/dev/null 2>&1; then
  docker-compose stop kafka hive-server || true
else
  docker stop netsec-kafka netsec-hive 2>/dev/null || true
fi

echo "All services stopped cleanly."
