"""Apache Spark Structured Streaming Pipeline (Layer 2 -> Layer 3 & Layer 4).

Runs three concurrent streaming queries in a single SparkSession:
1. `raw_datalake`      : Appends Snappy Parquet partitioned by `event_date` (15s trigger, checkpointed).
2. `minute_metrics`    : 1-minute tumbling window + 2-minute watermark (`update`, 5s trigger) ->
                         atomic write to `data/serving/live_per_minute.parquet` and `live_metrics.json`.
3. `bruteforce_alerts` : Filters `category == "Brute-Force"`, 1-minute window, `attempts > 20`
                         (`update`, 5s trigger) -> live upsert to Apache HBase (`ip_reputation`)
                         and atomic write to `data/serving/live_alerts.parquet`.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import pandas as pd
from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F
from pyspark.sql.types import IntegerType, LongType, StringType, StructField, StructType

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

import config
from storage.hbase_client import HBaseReputationClient, ip_to_subnet24

EVENT_SCHEMA = StructType(
    [
        StructField("src_ip", StringType(), True),
        StructField("port", IntegerType(), True),
        StructField("category", StringType(), True),
        StructField("bytes", LongType(), True),
        StructField("action", StringType(), True),
        StructField("timestamp", StringType(), True),
        StructField("gateway", StringType(), True),
        StructField("protocol", StringType(), True),
    ]
)

_METRICS_STATE: Dict[str, Any] = {
    "batches_processed": 0,
    "total_events_observed": 0,
    "active_alerts": 0,
    "last_batch_rows": 0,
    "last_updated": None,
    "hbase_backend": "pending",
}

_MINUTE_HISTORY: pd.DataFrame = pd.DataFrame()
_ALERT_HISTORY: pd.DataFrame = pd.DataFrame()
_HBASE_CLIENT: HBaseReputationClient | None = None


def _get_hbase() -> HBaseReputationClient:
    global _HBASE_CLIENT
    if _HBASE_CLIENT is None:
        _HBASE_CLIENT = HBaseReputationClient()
    return _HBASE_CLIENT


def _atomic_write_parquet(df: pd.DataFrame, target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".parquet", dir=str(target_path.parent))
    os.close(fd)
    try:
        df.to_parquet(tmp_name, engine="pyarrow", compression="snappy", index=False)
        os.replace(tmp_name, target_path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def _atomic_write_json(payload: Dict[str, Any], target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(target_path.parent))
    os.close(fd)
    try:
        with open(tmp_name, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp_name, target_path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def process_minute_metrics(batch_df: DataFrame, batch_id: int) -> None:
    """Update live per-minute category snapshot & metrics JSON for Streamlit Tab 1."""
    global _MINUTE_HISTORY
    pdf = batch_df.toPandas()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if not pdf.empty:
        pdf["window_start"] = pdf["window_start"].astype(str)
        if _MINUTE_HISTORY.empty:
            _MINUTE_HISTORY = pdf
        else:
            combined = pd.concat([_MINUTE_HISTORY, pdf], ignore_index=True)
            _MINUTE_HISTORY = (
                combined.sort_values("event_count")
                .drop_duplicates(subset=["window_start", "category"], keep="last")
                .sort_values("window_start")
                .tail(360)
                .reset_index(drop=True)
            )
        _atomic_write_parquet(_MINUTE_HISTORY, config.LIVE_PER_MINUTE_PATH)

    batch_events = int(pdf["event_count"].sum()) if not pdf.empty else 0
    _METRICS_STATE["batches_processed"] += 1
    _METRICS_STATE["last_batch_rows"] = batch_events
    _METRICS_STATE["total_events_observed"] = (
        int(_MINUTE_HISTORY["event_count"].sum()) if not _MINUTE_HISTORY.empty else 0
    )
    _METRICS_STATE["last_updated"] = now_iso
    _atomic_write_json(_METRICS_STATE, config.LIVE_METRICS_PATH)

    if batch_events > 0:
        print(
            f"[Stream:minute_metrics] batch={batch_id} rows={len(pdf)} "
            f"events_in_update={batch_events} total_window_events={_METRICS_STATE['total_events_observed']}"
        )


def process_bruteforce_alerts(batch_df: DataFrame, batch_id: int) -> None:
    """Escalate Brute-Force IPs (>20 attempts/min) to Apache HBase and update live_alerts.parquet."""
    global _ALERT_HISTORY
    pdf = batch_df.toPandas()
    if pdf.empty:
        return

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pdf["window_start"] = pdf["window_start"].astype(str)
    pdf["risk_score"] = pdf["attempts"].apply(lambda c: max(90, min(100, 75 + int(c) // 5)))
    pdf["last_action"] = "BLOCKED"
    pdf["detected_at"] = now_iso

    client = _get_hbase()
    backend_used = "unavailable"
    for row in pdf.itertuples(index=False):
        try:
            backend_used = client.upsert_ip(
                ip_address=str(row.src_ip),
                info_fields={
                    "country": "EXT",
                    "asn": "AS-DYNAMIC",
                    "entity_type": "Live-Attacker",
                    "subnet": ip_to_subnet24(str(row.src_ip)),
                },
                threat_fields={
                    "risk_score": int(row.risk_score),
                    "category": "Brute-Force",
                    "last_action": "BLOCKED",
                    "attempts_1m": int(row.attempts),
                    "updated_at": now_iso,
                },
            )
        except Exception as exc:
            print(f"[Stream:alert] HBase upsert failed for {row.src_ip}: {exc}")

    if _ALERT_HISTORY.empty:
        _ALERT_HISTORY = pdf
    else:
        combined = pd.concat([_ALERT_HISTORY, pdf], ignore_index=True)
        _ALERT_HISTORY = (
            combined.sort_values("attempts")
            .drop_duplicates(subset=["window_start", "src_ip"], keep="last")
            .sort_values("detected_at", ascending=False)
            .head(200)
            .reset_index(drop=True)
        )

    _atomic_write_parquet(_ALERT_HISTORY, config.LIVE_ALERTS_PATH)
    _METRICS_STATE["active_alerts"] = len(_ALERT_HISTORY)
    _METRICS_STATE["hbase_backend"] = backend_used
    _METRICS_STATE["last_updated"] = now_iso
    _atomic_write_json(_METRICS_STATE, config.LIVE_METRICS_PATH)

    print(
        f"[Stream:bruteforce_alerts] batch={batch_id} escalated={len(pdf)} IP(s) "
        f"-> HBase ({backend_used}): {list(pdf['src_ip'].unique())}"
    )


def build_spark_session() -> SparkSession:
    return (
        SparkSession.builder.appName("NetSec-RealTime-Threat-Streaming")
        .master("local[2]")
        .config("spark.driver.memory", config.SPARK_DRIVER_MEMORY)
        .config("spark.sql.shuffle.partitions", str(config.SPARK_SHUFFLE_PARTITIONS))
        .config("spark.jars.packages", config.SPARK_KAFKA_PACKAGE)
        .config("spark.sql.parquet.compression.codec", "snappy")
        .config("spark.ui.showConsoleProgress", "false")
        .getOrCreate()
    )


def main() -> None:
    config.ensure_directories()
    spark = build_spark_session()
    spark.sparkContext.setLogLevel("WARN")

    print(
        f"[Stream] Starting Spark Structured Streaming from Kafka "
        f"'{config.KAFKA_BOOTSTRAP_SERVERS}' topic='{config.KAFKA_TOPIC}'..."
    )

    raw_kafka = (
        spark.readStream.format("kafka")
        .option("kafka.bootstrap.servers", config.KAFKA_BOOTSTRAP_SERVERS)
        .option("subscribe", config.KAFKA_TOPIC)
        .option("startingOffsets", "latest")
        .option("failOnDataLoss", "false")
        .load()
    )

    parsed = (
        raw_kafka.selectExpr("CAST(value AS STRING) AS json_str")
        .select(F.from_json(F.col("json_str"), EVENT_SCHEMA).alias("data"))
        .select("data.*")
        .filter(F.col("src_ip").isNotNull())
        .withColumn("event_ts", F.to_timestamp(F.col("timestamp")))
        .withColumn("event_date", F.date_format(F.col("event_ts"), "yyyy-MM-dd"))
    )

    # Query 1: Append clean Hive-friendly Parquet Data Lake (partitioned by event_date)
    lake_df = parsed.select(
        "src_ip",
        "port",
        "category",
        "bytes",
        "action",
        "timestamp",
        "gateway",
        "protocol",
        "event_date",
    )
    q_lake = (
        lake_df.writeStream.queryName("raw_datalake")
        .format("parquet")
        .outputMode("append")
        .partitionBy("event_date")
        .option("path", str(config.LAKE_LIVE_DIR))
        .option("checkpointLocation", str(config.CHECKPOINT_DIR / "raw_datalake"))
        .trigger(processingTime="15 seconds")
        .start()
    )

    # Query 2: Real-time 1-minute category metrics (2-minute watermark)
    minute_agg = (
        parsed.withWatermark("event_ts", config.WATERMARK_DELAY)
        .groupBy(F.window(F.col("event_ts"), "1 minute"), F.col("category"))
        .agg(
            F.count("*").alias("event_count"),
            F.sum("bytes").alias("total_bytes"),
            F.sum(F.when(F.col("action") == "BLOCKED", 1).otherwise(0)).alias("blocked_count"),
        )
        .select(
            F.col("window.start").alias("window_start"),
            "category",
            "event_count",
            "total_bytes",
            "blocked_count",
        )
    )
    q_minute = (
        minute_agg.writeStream.queryName("minute_metrics")
        .outputMode("update")
        .foreachBatch(process_minute_metrics)
        .option("checkpointLocation", str(config.CHECKPOINT_DIR / "minute_metrics"))
        .trigger(processingTime="5 seconds")
        .start()
    )

    # Query 3: Real-time Brute-Force detector (>20 attempts/min) -> HBase upsert
    bf_alerts = (
        parsed.filter(F.col("category") == "Brute-Force")
        .withWatermark("event_ts", config.WATERMARK_DELAY)
        .groupBy(F.window(F.col("event_ts"), "1 minute"), F.col("src_ip"))
        .agg(
            F.count("*").alias("attempts"),
            F.max("gateway").alias("gateway"),
        )
        .filter(F.col("attempts") > config.BRUTEFORCE_THRESHOLD)
        .select(
            F.col("window.start").alias("window_start"),
            "src_ip",
            "attempts",
            "gateway",
        )
    )
    q_alerts = (
        bf_alerts.writeStream.queryName("bruteforce_alerts")
        .outputMode("update")
        .foreachBatch(process_bruteforce_alerts)
        .option("checkpointLocation", str(config.CHECKPOINT_DIR / "bruteforce_alerts"))
        .trigger(processingTime="5 seconds")
        .start()
    )

    print("[Stream] All 3 streaming queries active: raw_datalake, minute_metrics, bruteforce_alerts.")
    try:
        spark.streams.awaitAnyTermination()
    except KeyboardInterrupt:
        print("[Stream] Shutting down streaming queries gracefully...")
        for query in (q_lake, q_minute, q_alerts):
            if query.isActive:
                query.stop()
    finally:
        if _HBASE_CLIENT is not None:
            _HBASE_CLIENT.close()
        spark.stop()


if __name__ == "__main__":
    main()
