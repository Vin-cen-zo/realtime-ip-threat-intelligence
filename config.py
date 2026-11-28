"""Centralized configuration for the Real-Time IP Threat Intelligence Platform."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# Directory Layout
DATA_DIR = BASE_DIR / "data"
REF_DIR = DATA_DIR / "ref"
LAKE_DIR = DATA_DIR / "lake"
LAKE_LIVE_DIR = LAKE_DIR / "access_logs"
LAKE_HIST_DIR = LAKE_DIR / "historical"
CHECKPOINT_DIR = DATA_DIR / "chk"
SERVING_DIR = DATA_DIR / "serving"
LOGS_DIR = BASE_DIR / "logs"

# Reference & Serving Artifact Paths
THREAT_REF_CSV = REF_DIR / "threat_ref.csv"
LIVE_PER_MINUTE_PATH = SERVING_DIR / "live_per_minute.parquet"
LIVE_ALERTS_PATH = SERVING_DIR / "live_alerts.parquet"
LIVE_METRICS_PATH = SERVING_DIR / "live_metrics.json"
DAILY_AGG_PATH = SERVING_DIR / "daily_agg.parquet"
PROTOCOL_FUNNEL_PATH = SERVING_DIR / "protocol_funnel.parquet"
DAILY_FORECAST_PATH = SERVING_DIR / "daily_forecast.parquet"
FORECAST_SUMMARY_PATH = SERVING_DIR / "forecast_summary.json"
IP_RECOMMENDATIONS_PATH = SERVING_DIR / "ip_recommendations.parquet"
SUBNET_RECOMMENDATIONS_PATH = SERVING_DIR / "subnet_recommendations.parquet"

# Layer 1: Apache Kafka (KRaft)
KAFKA_BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
KAFKA_TOPIC = os.getenv("KAFKA_TOPIC", "access_logs")
KAFKA_PARTITIONS = int(os.getenv("KAFKA_PARTITIONS", "3"))
KAFKA_RETENTION_MS = int(os.getenv("KAFKA_RETENTION_MS", "604800000"))

# Layer 3: Apache HBase (Native VM)
HBASE_HOST = os.getenv("HBASE_HOST", "localhost")
HBASE_THRIFT_PORT = int(os.getenv("HBASE_THRIFT_PORT", "9090"))
HBASE_REST_PORT = int(os.getenv("HBASE_REST_PORT", "8080"))
HBASE_MASTER_UI_PORT = int(os.getenv("HBASE_MASTER_UI_PORT", "16010"))
HBASE_TABLE = os.getenv("HBASE_TABLE", "ip_reputation")
HBASE_CF_INFO = "info"
HBASE_CF_THREAT = "threat"

# Layer 2 (Batch): Apache Hive
HIVE_HOST = os.getenv("HIVE_HOST", "localhost")
HIVE_PORT = int(os.getenv("HIVE_PORT", "10000"))
HIVE_UI_PORT = int(os.getenv("HIVE_UI_PORT", "10002"))

# Layer 2 (Compute): Apache Spark
SPARK_DRIVER_MEMORY = os.getenv("SPARK_DRIVER_MEMORY", "1536m")
SPARK_BATCH_MEMORY = os.getenv("SPARK_BATCH_MEMORY", "1024m")
SPARK_SHUFFLE_PARTITIONS = int(os.getenv("SPARK_SHUFFLE_PARTITIONS", "3"))
SPARK_KAFKA_PACKAGE = os.getenv(
    "SPARK_KAFKA_PACKAGE",
    "org.apache.spark:spark-sql-kafka-0-10_2.13:4.2.0",
)

# Detection & Policy Thresholds
BRUTEFORCE_THRESHOLD = int(os.getenv("BRUTEFORCE_THRESHOLD", "20"))
WATERMARK_DELAY = os.getenv("WATERMARK_DELAY", "2 minutes")
HIGH_RISK_SCORE = int(os.getenv("HIGH_RISK_SCORE", "85"))
SUBNET_MIN_HIGH_RISK_IPS = int(os.getenv("SUBNET_MIN_HIGH_RISK_IPS", "3"))
DEMO_TARGET_IP = os.getenv("DEMO_TARGET_IP", "203.0.113.99")

# Layer 5: Streamlit Dashboard
STREAMLIT_HOST = os.getenv("STREAMLIT_HOST", "0.0.0.0")
STREAMLIT_PORT = int(os.getenv("STREAMLIT_PORT", "8501"))

# Canonical Event Categories, Protocols, & Gateways
THREAT_CATEGORIES = [
    "Brute-Force",
    "Port-Scan",
    "DDoS",
    "SQL-Injection",
    "Bot-Scraping",
    "Normal",
]
PROTOCOLS = ["tcp", "udp", "http", "https"]
GATEWAYS = ["GW-01", "GW-02", "GW-03", "GW-04", "GW-05"]


def ensure_directories() -> None:
    """Create required runtime directories if they do not exist."""
    for directory in (
        REF_DIR,
        LAKE_LIVE_DIR,
        LAKE_HIST_DIR,
        CHECKPOINT_DIR,
        SERVING_DIR,
        LOGS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
