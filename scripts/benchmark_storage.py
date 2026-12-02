"""Storage & Protocol Micro-Benchmarks (Benchmarks #7 & #8).

Benchmark #7: HBase Point-Lookup (single IP) vs Parquet Data Lake Scan
    Proves Layer 3 dual storage (HBase + Parquet) is complementary, not redundant.

Benchmark #8: HBase Client Protocol — Thrift (:9090) vs REST (:8080)
    Proves Decision K2 (Thrift primary with REST auto-fallback).
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path
from typing import Dict, List

import pyarrow.dataset as ds

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from storage.hbase_client import HBaseReputationClient

TEST_IPS = [
    "185.220.101.5",
    "185.220.101.12",
    "45.155.205.10",
    "45.155.205.25",
    "192.168.10.5",
]


def summarize(samples_ms: List[float]) -> Dict[str, float]:
    ordered = sorted(samples_ms)
    n = len(ordered)
    p95_idx = min(n - 1, max(0, int(round(0.95 * (n - 1)))))
    return {
        "n": n,
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "mean_ms": round(statistics.mean(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "max_ms": round(ordered[-1], 3),
    }


def bench_hbase(prefer_rest: bool, iterations: int = 50, warmup: int = 5) -> Dict[str, object]:
    client = HBaseReputationClient(prefer_rest=prefer_rest)
    try:
        # Warmup
        for i in range(warmup):
            client.get_ip(TEST_IPS[i % len(TEST_IPS)])

        samples: List[float] = []
        hits = 0
        backends = set()
        for i in range(iterations):
            ip = TEST_IPS[i % len(TEST_IPS)]
            rec, latency_ms, backend = client.get_ip(ip)
            samples.append(latency_ms)
            backends.add(backend)
            if rec is not None:
                hits += 1

        return {
            "backend": ",".join(sorted(backends)),
            "hits": hits,
            "iterations": iterations,
            "stats": summarize(samples),
        }
    finally:
        client.close()


def bench_parquet_pyarrow(iterations: int = 5, warmup: int = 1) -> Dict[str, object]:
    lake_path = config.LAKE_HIST_DIR
    parquet_files = list(lake_path.glob("event_date=*/*.parquet"))
    total_size_mb = sum(f.stat().st_size for f in parquet_files) / (1024 * 1024)

    target_ip = TEST_IPS[0]

    def run_once() -> tuple[float, int]:
        t0 = time.perf_counter()
        dataset = ds.dataset(str(lake_path), format="parquet", partitioning="hive")
        table = dataset.to_table(
            columns=["src_ip", "category", "action", "event_date"],
            filter=ds.field("src_ip") == target_ip,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return elapsed_ms, table.num_rows

    for _ in range(warmup):
        run_once()

    samples: List[float] = []
    matched_rows = 0
    for _ in range(iterations):
        ms, rows = run_once()
        samples.append(ms)
        matched_rows = rows

    # Also measure total rows in historical lake once
    full_ds = ds.dataset(str(lake_path), format="parquet", partitioning="hive")
    total_rows = full_ds.count_rows()

    return {
        "engine": "pyarrow.dataset (column pruning + filter pushdown)",
        "target_ip": target_ip,
        "parquet_files": len(parquet_files),
        "total_size_mb": round(total_size_mb, 2),
        "total_lake_rows": total_rows,
        "matched_rows": matched_rows,
        "stats": summarize(samples),
    }


def bench_parquet_spark(iterations: int = 3, warmup: int = 1) -> Dict[str, object]:
    from pyspark.sql import SparkSession
    from pyspark.sql.functions import col

    spark = (
        SparkSession.builder.appName("Benchmark-Parquet-Lookup")
        .master("local[*]")
        .config("spark.driver.memory", config.SPARK_BATCH_MEMORY)
        .config("spark.sql.shuffle.partitions", str(config.SPARK_SHUFFLE_PARTITIONS))
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")
    target_ip = TEST_IPS[0]
    try:
        df = spark.read.parquet(str(config.LAKE_HIST_DIR))
        for _ in range(warmup):
            _ = df.filter(col("src_ip") == target_ip).select("src_ip", "category", "action").collect()

        samples: List[float] = []
        matched_rows = 0
        for _ in range(iterations):
            t0 = time.perf_counter()
            rows = df.filter(col("src_ip") == target_ip).select("src_ip", "category", "action").collect()
            samples.append((time.perf_counter() - t0) * 1000.0)
            matched_rows = len(rows)

        return {
            "engine": "PySpark 4.2.0 SQL (warm JVM)",
            "target_ip": target_ip,
            "matched_rows": matched_rows,
            "stats": summarize(samples),
        }
    finally:
        spark.stop()


def main() -> None:
    print("=" * 78)
    print("BENCHMARK #7 & #8: HBASE vs PARQUET LOOKUP & THRIFT vs REST PROTOCOL")
    print("=" * 78)

    thrift_res = bench_hbase(prefer_rest=False, iterations=50, warmup=5)
    rest_res = bench_hbase(prefer_rest=True, iterations=50, warmup=5)
    pyarrow_res = bench_parquet_pyarrow(iterations=5, warmup=1)
    spark_res = bench_parquet_spark(iterations=3, warmup=1)

    thrift_med = thrift_res["stats"]["median_ms"]  # type: ignore[index]
    rest_med = rest_res["stats"]["median_ms"]  # type: ignore[index]
    pyarrow_med = pyarrow_res["stats"]["median_ms"]  # type: ignore[index]
    spark_med = spark_res["stats"]["median_ms"]  # type: ignore[index]

    results = {
        "benchmark_7_hbase_vs_parquet": {
            "hbase_thrift": thrift_res,
            "parquet_pyarrow": pyarrow_res,
            "parquet_spark": spark_res,
            "speedup_hbase_vs_pyarrow": round(pyarrow_med / thrift_med, 1) if thrift_med > 0 else 0,
            "speedup_hbase_vs_spark": round(spark_med / thrift_med, 1) if thrift_med > 0 else 0,
        },
        "benchmark_8_thrift_vs_rest": {
            "thrift_9090": thrift_res,
            "rest_8080": rest_res,
            "speedup_thrift_vs_rest": round(rest_med / thrift_med, 2) if thrift_med > 0 else 0,
        },
    }

    out_path = config.SERVING_DIR / "benchmark_storage_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    print("\n--- BENCHMARK #7: Single-IP Lookup — HBase vs Parquet Data Lake ---")
    print(f"HBase Thrift (:9090)   : median={thrift_med:.3f} ms | mean={thrift_res['stats']['mean_ms']:.3f} ms | p95={thrift_res['stats']['p95_ms']:.3f} ms")  # type: ignore[index]
    print(f"Parquet (PyArrow scan) : median={pyarrow_med:.3f} ms | mean={pyarrow_res['stats']['mean_ms']:.3f} ms | rows={pyarrow_res['total_lake_rows']:,} ({pyarrow_res['parquet_files']} files, {pyarrow_res['total_size_mb']} MB)")  # type: ignore[index]
    print(f"Parquet (Spark SQL)    : median={spark_med:.3f} ms | mean={spark_res['stats']['mean_ms']:.3f} ms | matched={spark_res['matched_rows']}")  # type: ignore[index]
    print(f"Speedup (HBase vs PyArrow): {results['benchmark_7_hbase_vs_parquet']['speedup_hbase_vs_pyarrow']}x faster")
    print(f"Speedup (HBase vs Spark)  : {results['benchmark_7_hbase_vs_parquet']['speedup_hbase_vs_spark']}x faster")

    print("\n--- BENCHMARK #8: HBase Client Protocol — Thrift (:9090) vs REST (:8080) ---")
    print(f"Thrift (:9090, binary) : median={thrift_med:.3f} ms | mean={thrift_res['stats']['mean_ms']:.3f} ms | p95={thrift_res['stats']['p95_ms']:.3f} ms")  # type: ignore[index]
    print(f"REST   (:8080, HTTP)   : median={rest_med:.3f} ms | mean={rest_res['stats']['mean_ms']:.3f} ms | p95={rest_res['stats']['p95_ms']:.3f} ms")  # type: ignore[index]
    print(f"Speedup (Thrift vs REST): {results['benchmark_8_thrift_vs_rest']['speedup_thrift_vs_rest']}x faster")
    print(f"\nSaved full JSON results to: {out_path}")


if __name__ == "__main__":
    main()
