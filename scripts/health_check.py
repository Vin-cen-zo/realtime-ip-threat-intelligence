"""Automated 5-Layer Health Check & Resource Verifier.

Exit code 0 = all 5 layers healthy; exit code 1 = one or more layers degraded.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path
from typing import List, Tuple

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from storage.hbase_client import HBaseReputationClient


def check_tcp(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_kafka() -> Tuple[bool, str]:
    if not check_tcp("127.0.0.1", 9092):
        return False, "Port 9092 unreachable"
    try:
        from confluent_kafka.admin import AdminClient

        admin = AdminClient({"bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS})
        md = admin.list_topics(timeout=5)
        if config.KAFKA_TOPIC in md.topics:
            parts = len(md.topics[config.KAFKA_TOPIC].partitions)
            return True, f"Broker OK | topic='{config.KAFKA_TOPIC}' ({parts} partitions)"
        return True, f"Broker OK | topic='{config.KAFKA_TOPIC}' not yet created"
    except Exception as exc:
        return False, f"Kafka client error: {exc}"


def check_hbase() -> Tuple[bool, str]:
    client = HBaseReputationClient()
    try:
        ok, backend, ping_ms = client.ping()
        if not ok:
            return False, "Neither Thrift (:9090) nor REST (:8080) reachable"
        rec, lookup_ms, read_backend = client.get_ip("185.220.101.5")
        found_str = "found" if rec else "not-seeded"
        return True, f"Backend={read_backend.upper()} | ping={ping_ms:.1f}ms | lookup={lookup_ms:.2f}ms ({found_str})"
    except Exception as exc:
        return False, f"HBase error: {exc}"
    finally:
        client.close()


def check_hive() -> Tuple[bool, str]:
    jdbc_ok = check_tcp(config.HIVE_HOST, config.HIVE_PORT)
    ui_ok = check_tcp(config.HIVE_HOST, config.HIVE_UI_PORT)
    if jdbc_ok and ui_ok:
        return True, f"HiveServer2 JDBC :{config.HIVE_PORT} & Web UI :{config.HIVE_UI_PORT} reachable"
    return False, f"JDBC={jdbc_ok}, WebUI={ui_ok} (Hive may still be warming up)"


def check_datalake_and_serving() -> Tuple[bool, str]:
    hist_cnt = len(list(config.LAKE_HIST_DIR.glob("event_date=*/*.parquet")))
    live_cnt = len(list(config.LAKE_LIVE_DIR.glob("event_date=*/*.parquet")))
    serving_files = [
        config.DAILY_AGG_PATH,
        config.PROTOCOL_FUNNEL_PATH,
        config.DAILY_FORECAST_PATH,
        config.IP_RECOMMENDATIONS_PATH,
    ]
    missing = [p.name for p in serving_files if not p.exists()]
    if hist_cnt > 0 and not missing:
        return True, f"Historical={hist_cnt} parts | Live={live_cnt} parts | Batch serving views OK"
    return False, f"Historical={hist_cnt} parts | Live={live_cnt} parts | Missing={missing}"


def check_streamlit() -> Tuple[bool, str]:
    try:
        resp = requests.get(f"http://127.0.0.1:{config.STREAMLIT_PORT}/_stcore/health", timeout=3)
        if resp.status_code == 200:
            return True, f"Streamlit UI healthy on :{config.STREAMLIT_PORT}"
        return False, f"HTTP {resp.status_code}"
    except Exception as exc:
        return False, f"Streamlit unreachable: {exc}"


def read_linux_ram() -> str:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return "N/A (non-Linux host)"
    vals = {}
    for line in meminfo.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            vals[parts[0].rstrip(":")] = int(parts[1])
    total_gib = vals.get("MemTotal", 0) / (1024 * 1024)
    avail_gib = vals.get("MemAvailable", 0) / (1024 * 1024)
    used_gib = total_gib - avail_gib
    return f"{used_gib:.2f} GiB / {total_gib:.2f} GiB used (free/avail: {avail_gib:.2f} GiB)"


def main() -> int:
    checks: List[Tuple[str, Tuple[bool, str]]] = [
        ("Layer 1: Apache Kafka KRaft", check_kafka()),
        ("Layer 2: Apache Hive (Tez) ", check_hive()),
        ("Layer 3: Apache HBase      ", check_hbase()),
        ("Layer 3/4: Lake & Serving  ", check_datalake_and_serving()),
        ("Layer 5: Streamlit SOC UI  ", check_streamlit()),
    ]

    print("=" * 78)
    print("REAL-TIME IP THREAT INTELLIGENCE — 5-LAYER SYSTEM HEALTH CHECK")
    print("=" * 78)
    all_ok = True
    for label, (ok, detail) in checks:
        status = "OK  " if ok else "FAIL"
        print(f"[{status}] {label} -> {detail}")
        if not ok:
            all_ok = False
    print("-" * 78)
    print(f"[INFO] Memory Usage : {read_linux_ram()}")
    print("=" * 78)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
