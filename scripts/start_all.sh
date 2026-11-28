#!/usr/bin/env bash
# =============================================================================
# Start all 5 layers of the Real-Time IP Threat Intelligence Platform (Hybrid VM)
# Order: Docker (Kafka KRaft + Hive) -> Native HBase + Thrift + REST ->
#        Seed HBase & Historical Parquet (if empty) -> Initial Batch ETL ->
#        Spark Structured Streaming -> Kafka Normal Producer -> Streamlit UI
# =============================================================================
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_DIR"

VENV_PY="$PROJECT_DIR/.venv/bin/python"
HBASE_HOME="${HBASE_HOME:-$HOME/bigdata/hbase-2.6.7}"
JAVA_17_HOME="${JAVA_17_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}"
LOGS_DIR="$PROJECT_DIR/logs"
mkdir -p "$LOGS_DIR"

if [[ ! -x "$VENV_PY" ]]; then
  echo "[ERROR] Virtual environment not found at $VENV_PY"
  echo "Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
  exit 1
fi

echo "=== [1/6] Starting Docker Services (Kafka KRaft + HiveServer2) ==="
if docker compose version >/dev/null 2>&1; then
  docker compose up -d kafka hive-server
elif command -v docker-compose >/dev/null 2>&1; then
  docker-compose up -d kafka hive-server
else
  echo "docker compose plugin not found — using direct docker run fallback..."
  docker network inspect netsec-network >/dev/null 2>&1 || docker network create netsec-network

  if docker ps -a --format '{{.Names}}' | grep -qx "netsec-kafka"; then
    docker start netsec-kafka >/dev/null
  else
    docker run -d \
      --name netsec-kafka \
      --restart unless-stopped \
      --memory 900m \
      --network netsec-network \
      -p 0.0.0.0:9092:9092 \
      -p 29092:29092 \
      -e KAFKA_NODE_ID=1 \
      -e KAFKA_PROCESS_ROLES=broker,controller \
      -e KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092,PLAINTEXT_INTERNAL://0.0.0.0:29092,CONTROLLER://0.0.0.0:9093 \
      -e KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092,PLAINTEXT_INTERNAL://netsec-kafka:29092 \
      -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER \
      -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT,PLAINTEXT_INTERNAL:PLAINTEXT \
      -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093 \
      -e KAFKA_INTER_BROKER_LISTENER_NAME=PLAINTEXT_INTERNAL \
      -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 \
      -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1 \
      -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1 \
      -e KAFKA_NUM_PARTITIONS=3 \
      -e KAFKA_LOG_RETENTION_MS=604800000 \
      -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=true \
      -e KAFKA_HEAP_OPTS="-Xmx512m -Xms512m" \
      apache/kafka:4.3.1 >/dev/null
  fi

  if docker ps -a --format '{{.Names}}' | grep -qx "netsec-hive"; then
    docker start netsec-hive >/dev/null
  else
    mkdir -p "$PROJECT_DIR/data"
    docker run -d \
      --name netsec-hive \
      --restart unless-stopped \
      --memory 1600m \
      --network netsec-network \
      -p 0.0.0.0:10000:10000 \
      -p 0.0.0.0:10002:10002 \
      -e SERVICE_NAME=hiveserver2 \
      -e HADOOP_HEAPSIZE=768 \
      -e HIVE_OPTS="-Xmx768m" \
      -v "$PROJECT_DIR/data:/data" \
      -v "$PROJECT_DIR/storage/hive_ddl.sql:/opt/hive/hive_ddl.sql:ro" \
      apache/hive:4.2.1 >/dev/null
  fi
fi

echo "Waiting for Kafka port 9092..."
for i in $(seq 1 30); do
  if (echo > /dev/tcp/127.0.0.1/9092) 2>/dev/null; then
    echo "Kafka is listening on :9092"
    break
  fi
  sleep 2
done

echo "=== [2/6] Starting Native Apache HBase + Thrift (:9090) + REST (:8080) ==="
if [[ -d "$HBASE_HOME" ]]; then
  if ! jps | grep -q "HMaster"; then
    "$HBASE_HOME/bin/start-hbase.sh"
    sleep 5
  else
    echo "HMaster already running."
  fi
  if ! jps | grep -q "ThriftServer"; then
    "$HBASE_HOME/bin/hbase-daemon.sh" start thrift -p 9090
  else
    echo "HBase ThriftServer already running."
  fi
  if ! jps | grep -q "RESTServer"; then
    "$HBASE_HOME/bin/hbase-daemon.sh" start rest -p 8080
  else
    echo "HBase RESTServer already running."
  fi
  echo "Waiting for HBase Thrift (:9090) or REST (:8080)..."
  for i in $(seq 1 30); do
    if (echo > /dev/tcp/127.0.0.1/9090) 2>/dev/null || (echo > /dev/tcp/127.0.0.1/8080) 2>/dev/null; then
      echo "HBase API port ready."
      break
    fi
    sleep 2
  done
else
  echo "[WARN] HBASE_HOME ($HBASE_HOME) not found — assuming HBase is already running."
fi

echo "=== [3/6] Ensuring HBase Seed & 90-Day Historical Parquet Lake ==="
export JAVA_HOME="$JAVA_17_HOME"
export PATH="$JAVA_HOME/bin:$PATH"

"$VENV_PY" storage/init_hbase.py
"$VENV_PY" storage/seed_historical.py

if [[ ! -f "$PROJECT_DIR/data/serving/daily_agg.parquet" ]]; then
  echo "Running initial Spark SQL Batch ETL..."
  "$VENV_PY" processing/batch/batch_etl.py
fi

echo "=== [4/6] Starting Spark Structured Streaming Pipeline ==="
if ! pgrep -f "processing/streaming/stream_pipeline.py" >/dev/null 2>&1; then
  nohup "$VENV_PY" processing/streaming/stream_pipeline.py > "$LOGS_DIR/stream_pipeline.log" 2>&1 &
  echo $! > "$LOGS_DIR/stream_pipeline.pid"
  echo "Spark Streaming started (PID $(cat "$LOGS_DIR/stream_pipeline.pid"))."
else
  echo "Spark Streaming already running."
fi

echo "=== [5/6] Starting Kafka Continuous Producer (Normal Mode: 30 EPS) ==="
if ! pgrep -f "ingestion/producer.py --mode normal" >/dev/null 2>&1; then
  nohup "$VENV_PY" ingestion/producer.py --mode normal --rate 30 > "$LOGS_DIR/producer.log" 2>&1 &
  echo $! > "$LOGS_DIR/producer.pid"
  echo "Kafka Producer started (PID $(cat "$LOGS_DIR/producer.pid"))."
else
  echo "Kafka Producer already running."
fi

echo "=== [6/6] Starting Streamlit SOC Dashboard (:8501) ==="
if ! pgrep -f "streamlit run serving/app.py" >/dev/null 2>&1; then
  nohup "$PROJECT_DIR/.venv/bin/streamlit" run serving/app.py \
    --server.address 0.0.0.0 \
    --server.port 8501 \
    --server.headless true > "$LOGS_DIR/streamlit.log" 2>&1 &
  echo $! > "$LOGS_DIR/streamlit.pid"
  echo "Streamlit started (PID $(cat "$LOGS_DIR/streamlit.pid"))."
else
  echo "Streamlit already running."
fi

echo ""
echo "All 5 layers launched! Wait ~15-20s for Spark & Hive warm-up, then run:"
echo "  .venv/bin/python scripts/health_check.py"
echo "Dashboard URL: http://localhost:8501 (Fallback Host: http://192.168.56.105:8501)"
