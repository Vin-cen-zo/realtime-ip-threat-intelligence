"""Apache Spark SQL Batch ETL & 4-Level SOC Analytics Generator.

Reads:
- data/lake/historical/  (90-day partitioned Snappy Parquet)
- data/lake/access_logs/ (live Spark Streaming Parquet, if present)
- data/ref/threat_ref.csv

Produces Serving Views in `data/serving/`:
1. daily_agg.parquet              (Descriptive: daily volume by category & action)
2. protocol_funnel.parquet        (Diagnostic: mitigation conversion funnel per protocol)
3. daily_forecast.parquet &
   forecast_summary.json          (Predictive: 14-day holdout Random Forest vs Naive MAE)
4. ip_recommendations.parquet &
   subnet_recommendations.parquet (Prescriptive: BLOCK/CHALLENGE/MONITOR + /24 isolation)
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from pyspark.sql import SparkSession
from pyspark.sql import functions as F
from sklearn.ensemble import RandomForestRegressor
from sklearn.metrics import mean_absolute_error

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

import config


def build_spark_session() -> SparkSession:
    return (
        SparkSession.builder.appName("NetSec-Batch-Analytics-ETL")
        .master("local[2]")
        .config("spark.driver.memory", config.SPARK_BATCH_MEMORY)
        .config("spark.sql.shuffle.partitions", str(config.SPARK_SHUFFLE_PARTITIONS))
        .config("spark.sql.parquet.compression.codec", "snappy")
        .config("spark.ui.showConsoleProgress", "false")
        .getOrCreate()
    )


def compute_predictive_forecast(daily_totals_pdf: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Compare Random Forest Regressor vs Naive baseline on the final 14-day holdout window."""
    df = daily_totals_pdf.sort_values("event_date").reset_index(drop=True)
    df["event_date_dt"] = pd.to_datetime(df["event_date"])
    df["day_idx"] = np.arange(len(df))
    df["dow"] = df["event_date_dt"].dt.day_of_week
    df["lag_1"] = df["total_events"].shift(1)
    df["lag_7"] = df["total_events"].shift(7)
    df["roll_7"] = df["total_events"].shift(1).rolling(7).mean()

    model_df = df.dropna().reset_index(drop=True)
    holdout = min(14, max(5, len(model_df) // 5))
    train = model_df.iloc[:-holdout].copy()
    test = model_df.iloc[-holdout:].copy()

    features = ["day_idx", "dow", "lag_1", "lag_7", "roll_7"]
    rf = RandomForestRegressor(n_estimators=120, max_depth=8, random_state=42)
    rf.fit(train[features], train["total_events"])

    test["rf_pred"] = np.round(rf.predict(test[features]), 1)
    test["naive_pred"] = test["lag_1"].astype(float)

    rf_mae = float(mean_absolute_error(test["total_events"], test["rf_pred"]))
    naive_mae = float(mean_absolute_error(test["total_events"], test["naive_pred"]))
    winner = "Naive (Lag-1)" if naive_mae <= rf_mae else "Random Forest"

    # Next-day forecast using the winning model
    last_row = model_df.iloc[-1]
    next_date = (last_row["event_date_dt"] + timedelta(days=1)).strftime("%Y-%m-%d")
    next_naive = float(last_row["total_events"])
    next_rf_x = pd.DataFrame(
        [
            {
                "day_idx": int(last_row["day_idx"]) + 1,
                "dow": (last_row["event_date_dt"] + timedelta(days=1)).day_of_week,
                "lag_1": float(last_row["total_events"]),
                "lag_7": float(model_df.iloc[-7]["total_events"]) if len(model_df) >= 7 else float(last_row["total_events"]),
                "roll_7": float(model_df["total_events"].tail(7).mean()),
            }
        ]
    )
    next_rf = float(rf.predict(next_rf_x)[0])
    recommended_forecast = int(round(next_naive if winner.startswith("Naive") else next_rf))

    forecast_df = test[["event_date", "total_events", "naive_pred", "rf_pred"]].copy()
    forecast_df = forecast_df.rename(columns={"total_events": "actual_events"})

    summary = {
        "holdout_days": int(holdout),
        "naive_mae": round(naive_mae, 2),
        "rf_mae": round(rf_mae, 2),
        "selected_model": winner,
        "next_date": next_date,
        "next_day_forecast": recommended_forecast,
        "next_day_naive": int(round(next_naive)),
        "next_day_rf": int(round(next_rf)),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return forecast_df, summary


def main() -> None:
    start_t = time.perf_counter()
    config.ensure_directories()

    spark = build_spark_session()
    spark.sparkContext.setLogLevel("WARN")

    try:
        hist_parts = list(config.LAKE_HIST_DIR.glob("event_date=*/*.parquet"))
        live_parts = list(config.LAKE_LIVE_DIR.glob("event_date=*/*.parquet"))

        if not hist_parts and not live_parts:
            raise RuntimeError(
                "No Parquet data found in data/lake/historical or data/lake/access_logs. "
                "Run `python storage/seed_historical.py` first."
            )

        dfs = []
        if hist_parts:
            dfs.append(spark.read.option("basePath", str(config.LAKE_HIST_DIR)).parquet(str(config.LAKE_HIST_DIR)))
        if live_parts:
            dfs.append(spark.read.option("basePath", str(config.LAKE_LIVE_DIR)).parquet(str(config.LAKE_LIVE_DIR)))

        logs_df = dfs[0]
        for extra in dfs[1:]:
            logs_df = logs_df.unionByName(extra, allowMissingColumns=True)

        logs_df = logs_df.withColumn("event_date", F.col("event_date").cast("string"))

        ref_df = spark.read.csv(str(config.THREAT_REF_CSV), header=True, inferSchema=True)
        enriched = logs_df.join(ref_df, on="category", how="left").cache()
        total_rows = enriched.count()
        print(f"[BatchETL] Loaded {total_rows:,} rows from Parquet Data Lake + threat_ref.csv.")

        # 1. Descriptive: Daily Aggregation
        daily_agg = (
            enriched.groupBy("event_date", "category", "action", "gateway")
            .agg(
                F.count("*").alias("event_count"),
                F.sum("bytes").alias("total_bytes"),
                F.avg("base_risk_score").alias("avg_base_risk"),
            )
            .orderBy("event_date")
            .toPandas()
        )
        daily_agg.to_parquet(config.DAILY_AGG_PATH, engine="pyarrow", compression="snappy", index=False)

        # 2. Diagnostic: Protocol Mitigation Funnel
        funnel = (
            enriched.filter(F.col("category") != "Normal")
            .groupBy("protocol")
            .agg(
                F.count("*").alias("total_threats"),
                F.sum(F.when(F.col("action").isin("CHALLENGED", "BLOCKED"), 1).otherwise(0)).alias("challenged_or_blocked"),
                F.sum(F.when(F.col("action") == "BLOCKED", 1).otherwise(0)).alias("blocked"),
                F.sum(F.when(F.col("action") == "CHALLENGED", 1).otherwise(0)).alias("challenged_only"),
                F.sum(F.when(F.col("action") == "MONITORED", 1).otherwise(0)).alias("monitored_only"),
            )
            .toPandas()
        )
        funnel["challenge_to_block_pct"] = np.where(
            funnel["challenged_or_blocked"] > 0,
            np.round(100.0 * funnel["blocked"] / funnel["challenged_or_blocked"], 1),
            0.0,
        )
        funnel["overall_block_pct"] = np.where(
            funnel["total_threats"] > 0,
            np.round(100.0 * funnel["blocked"] / funnel["total_threats"], 1),
            0.0,
        )
        funnel = funnel.sort_values("challenge_to_block_pct").reset_index(drop=True)
        funnel.to_parquet(config.PROTOCOL_FUNNEL_PATH, engine="pyarrow", compression="snappy", index=False)

        # 3. Predictive: Daily Forecast (Random Forest vs Naive Holdout)
        daily_totals = (
            enriched.groupBy("event_date")
            .agg(F.count("*").alias("total_events"))
            .orderBy("event_date")
            .toPandas()
        )
        forecast_df, forecast_summary = compute_predictive_forecast(daily_totals)
        forecast_df.to_parquet(config.DAILY_FORECAST_PATH, engine="pyarrow", compression="snappy", index=False)
        with config.FORECAST_SUMMARY_PATH.open("w", encoding="utf-8") as fh:
            json.dump(forecast_summary, fh, indent=2)

        # 4. Prescriptive: IP Policy Recommendations & /24 Subnet Isolation
        ip_stats = (
            enriched.filter(F.col("category") != "Normal")
            .withColumn(
                "subnet",
                F.concat(F.regexp_extract(F.col("src_ip"), r"^(\d+\.\d+\.\d+)\.\d+$", 1), F.lit(".0/24")),
            )
            .groupBy("src_ip", "subnet")
            .agg(
                F.count("*").alias("total_hits"),
                F.sum(F.when(F.col("action") == "BLOCKED", 1).otherwise(0)).alias("blocked_hits"),
                F.max("base_risk_score").alias("max_base_risk"),
                F.first("category").alias("primary_category"),
            )
            .toPandas()
        )

        # Risk score combines category severity + frequency + block ratio
        hit_bonus = np.clip(np.log1p(ip_stats["total_hits"]) * 3.0, 0, 15)
        ip_stats["risk_score"] = np.clip(
            np.round(ip_stats["max_base_risk"].fillna(50) * 0.85 + hit_bonus),
            10,
            100,
        ).astype(int)
        ip_stats["recommended_policy"] = np.where(
            ip_stats["risk_score"] >= config.HIGH_RISK_SCORE,
            "BLOCK",
            np.where(ip_stats["risk_score"] >= 65, "CHALLENGE", "MONITOR"),
        )
        ip_stats = ip_stats.sort_values(["risk_score", "total_hits"], ascending=[False, False]).reset_index(drop=True)
        ip_stats.to_parquet(config.IP_RECOMMENDATIONS_PATH, engine="pyarrow", compression="snappy", index=False)

        high_risk = ip_stats[ip_stats["risk_score"] >= config.HIGH_RISK_SCORE]
        subnet_rec = (
            high_risk.groupby("subnet", as_index=False)
            .agg(
                high_risk_ip_count=("src_ip", "nunique"),
                avg_risk_score=("risk_score", "mean"),
                total_hits=("total_hits", "sum"),
                sample_ips=("src_ip", lambda s: ", ".join(list(s.head(4)))),
            )
        )
        subnet_rec = subnet_rec[subnet_rec["high_risk_ip_count"] >= config.SUBNET_MIN_HIGH_RISK_IPS].copy()
        subnet_rec["avg_risk_score"] = subnet_rec["avg_risk_score"].round(1)
        subnet_rec["action"] = "ISOLATE_CIDR_24"
        subnet_rec = subnet_rec.sort_values("high_risk_ip_count", ascending=False).reset_index(drop=True)
        subnet_rec.to_parquet(config.SUBNET_RECOMMENDATIONS_PATH, engine="pyarrow", compression="snappy", index=False)

        elapsed = time.perf_counter() - start_t
        print(
            f"[BatchETL] Completed in {elapsed:.2f}s | "
            f"Forecast winner={forecast_summary['selected_model']} "
            f"(Naive MAE={forecast_summary['naive_mae']} vs RF MAE={forecast_summary['rf_mae']}) | "
            f"Subnets flagged={len(subnet_rec)}"
        )
    finally:
        spark.stop()


if __name__ == "__main__":
    main()
