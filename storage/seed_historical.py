"""Generate 90-day partitioned Parquet historical data lake and threat reference CSV.

Produces:
- data/ref/threat_ref.csv
- data/lake/historical/event_date=YYYY-MM-DD/part-000.snappy.parquet

Synthetic distribution preserves empirical SOC patterns:
- Brute-Force is the dominant attack category (~85% blocked)
- UDP challenge->block conversion funnel is lower (~40%) than TCP (~56%) and HTTP (~55%)
- Mild upward trend over the last 14 days so Naive vs Random Forest evaluation is meaningful
- Clustered malicious /24 subnets (185.220.101.0/24 and 45.155.205.0/24)
"""

from __future__ import annotations

import argparse
import csv
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config

THREAT_REFERENCE_ROWS = [
    ("Brute-Force", "CRITICAL", 90, "CVE-2024-6387", "Auto-block IP >20 attempts/min; enforce SSH key auth"),
    ("DDoS", "CRITICAL", 88, "CVE-2023-44487", "Enable rate limiting & UDP sinkhole mitigation"),
    ("SQL-Injection", "HIGH", 85, "CVE-2024-21626", "Block at WAF & audit parameterized queries"),
    ("Port-Scan", "MEDIUM", 62, "CVE-2022-30190", "Challenge source & monitor lateral movement"),
    ("Bot-Scraping", "MEDIUM", 55, "CVE-2023-38545", "Apply adaptive CAPTCHA / JS challenge"),
    ("Normal", "LOW", 10, "NONE", "Allow traffic under baseline monitoring"),
]


def write_threat_reference() -> Path:
    config.ensure_directories()
    with config.THREAT_REF_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["category", "severity", "base_risk_score", "ref_cve", "mitigation_policy"])
        writer.writerows(THREAT_REFERENCE_ROWS)
    return config.THREAT_REF_CSV


def generate_historical_parquet(days: int = 90, base_rows_per_day: int = 6500, seed: int = 42, force: bool = False) -> int:
    config.ensure_directories()
    write_threat_reference()

    existing_parts = list(config.LAKE_HIST_DIR.glob("event_date=*/*.parquet"))
    if existing_parts and not force:
        print(f"[Seed] Historical Parquet already present ({len(existing_parts)} partitions). Skipping.")
        return len(existing_parts)

    if force and config.LAKE_HIST_DIR.exists():
        shutil.rmtree(config.LAKE_HIST_DIR)
        config.LAKE_HIST_DIR.mkdir(parents=True, exist_ok=True)

    rng = np.random.default_rng(seed)
    today_utc = datetime.now(timezone.utc).date()

    # Fixed high-risk IP pools (ensure clustered /24 subnets appear in batch analytics)
    subnet_a = [f"185.220.101.{h}" for h in (5, 19, 34, 48, 72, 101, 144, 188)]
    subnet_b = [f"45.155.205.{h}" for h in (14, 52, 89, 117, 163, 204, 233)]
    other_attackers = [f"103.152.118.{h}" for h in (11, 22, 44, 77, 91, 112, 155, 201)]
    other_attackers += [f"91.134.208.{h}" for h in (7, 18, 42, 65, 88, 120, 173, 219)]
    normal_ips = [f"104.24.{i // 25 + 1}.{(i % 25) + 10}" for i in range(250)]

    categories = np.array(["Brute-Force", "DDoS", "Port-Scan", "SQL-Injection", "Bot-Scraping", "Normal"])
    cat_probs = np.array([0.44, 0.17, 0.13, 0.08, 0.08, 0.10])
    gateways = np.array(config.GATEWAYS)

    total_rows = 0
    for day_offset in range(days, 0, -1):
        current_date = today_utc - timedelta(days=day_offset)
        date_str = current_date.isoformat()

        # Weekly seasonality + realistic upward trend in the final 21 days
        day_index = days - day_offset
        weekly_wave = 1.0 + 0.08 * np.sin(2 * np.pi * day_index / 7.0)
        trend_boost = 1.0 + (0.004 * day_index) + (0.022 * max(0, day_index - (days - 21)))
        noise = rng.normal(1.0, 0.04)
        n_rows = max(2500, int(base_rows_per_day * weekly_wave * trend_boost * noise))

        cats = rng.choice(categories, size=n_rows, p=cat_probs)
        protos = np.empty(n_rows, dtype=object)
        ports = np.empty(n_rows, dtype=np.int32)
        actions = np.empty(n_rows, dtype=object)
        src_ips = np.empty(n_rows, dtype=object)
        byte_sizes = np.empty(n_rows, dtype=np.int64)

        for cat in categories:
            mask = cats == cat
            cnt = int(mask.sum())
            if cnt == 0:
                continue

            if cat == "Brute-Force":
                protos[mask] = rng.choice(["tcp", "http", "https"], size=cnt, p=[0.65, 0.20, 0.15])
                ports[mask] = rng.choice([22, 3389, 80, 443], size=cnt, p=[0.60, 0.15, 0.15, 0.10])
                actions[mask] = rng.choice(["BLOCKED", "CHALLENGED", "MONITORED"], size=cnt, p=[0.85, 0.10, 0.05])
                pool = subnet_a + subnet_b + other_attackers
                src_ips[mask] = rng.choice(pool, size=cnt)
                byte_sizes[mask] = rng.integers(140, 480, size=cnt)
            elif cat == "DDoS":
                protos[mask] = rng.choice(["udp", "tcp", "http"], size=cnt, p=[0.62, 0.25, 0.13])
                ports[mask] = rng.choice([53, 123, 80, 443], size=cnt, p=[0.40, 0.22, 0.23, 0.15])
                # UDP mitigation gap: lower blocked rate (~40% on UDP vs higher on TCP/HTTP)
                proto_slice = protos[mask]
                act_slice = np.empty(cnt, dtype=object)
                udp_m = proto_slice == "udp"
                non_udp_m = ~udp_m
                if udp_m.any():
                    act_slice[udp_m] = rng.choice(
                        ["BLOCKED", "CHALLENGED", "MONITORED"],
                        size=int(udp_m.sum()),
                        p=[0.40, 0.48, 0.12],
                    )
                if non_udp_m.any():
                    act_slice[non_udp_m] = rng.choice(
                        ["BLOCKED", "CHALLENGED", "MONITORED"],
                        size=int(non_udp_m.sum()),
                        p=[0.68, 0.24, 0.08],
                    )
                actions[mask] = act_slice
                src_ips[mask] = rng.choice(subnet_b + other_attackers, size=cnt)
                byte_sizes[mask] = rng.integers(512, 4096, size=cnt)
            elif cat == "Port-Scan":
                protos[mask] = rng.choice(["tcp", "udp"], size=cnt, p=[0.70, 0.30])
                ports[mask] = rng.choice([21, 22, 23, 80, 443, 8080, 3306], size=cnt)
                actions[mask] = rng.choice(["BLOCKED", "CHALLENGED", "MONITORED"], size=cnt, p=[0.35, 0.45, 0.20])
                src_ips[mask] = rng.choice(other_attackers + normal_ips[:60], size=cnt)
                byte_sizes[mask] = rng.integers(64, 220, size=cnt)
            elif cat == "SQL-Injection":
                protos[mask] = rng.choice(["http", "https"], size=cnt, p=[0.55, 0.45])
                ports[mask] = rng.choice([80, 443, 8080], size=cnt, p=[0.50, 0.40, 0.10])
                actions[mask] = rng.choice(["BLOCKED", "CHALLENGED", "MONITORED"], size=cnt, p=[0.78, 0.16, 0.06])
                src_ips[mask] = rng.choice(subnet_a + other_attackers, size=cnt)
                byte_sizes[mask] = rng.integers(320, 1800, size=cnt)
            elif cat == "Bot-Scraping":
                protos[mask] = rng.choice(["http", "https"], size=cnt, p=[0.45, 0.55])
                ports[mask] = rng.choice([80, 443], size=cnt, p=[0.45, 0.55])
                actions[mask] = rng.choice(["BLOCKED", "CHALLENGED", "MONITORED"], size=cnt, p=[0.25, 0.50, 0.25])
                src_ips[mask] = rng.choice(other_attackers + normal_ips[:80], size=cnt)
                byte_sizes[mask] = rng.integers(250, 1200, size=cnt)
            else:
                protos[mask] = rng.choice(["https", "http", "tcp", "udp"], size=cnt, p=[0.50, 0.25, 0.15, 0.10])
                ports[mask] = rng.choice([443, 80, 22, 53], size=cnt, p=[0.55, 0.25, 0.10, 0.10])
                actions[mask] = rng.choice(["MONITORED", "CHALLENGED", "BLOCKED"], size=cnt, p=[0.90, 0.08, 0.02])
                src_ips[mask] = rng.choice(normal_ips, size=cnt)
                byte_sizes[mask] = rng.integers(128, 2048, size=cnt)

        seconds = rng.integers(0, 86400, size=n_rows)
        hours = seconds // 3600
        mins = (seconds % 3600) // 60
        secs = seconds % 60
        timestamps = [f"{date_str}T{h:02d}:{m:02d}:{s:02d}" for h, m, s in zip(hours, mins, secs)]

        df = pd.DataFrame(
            {
                "src_ip": src_ips,
                "port": ports.astype("int32"),
                "category": cats,
                "bytes": byte_sizes.astype("int64"),
                "action": actions,
                "timestamp": timestamps,
                "gateway": rng.choice(gateways, size=n_rows),
                "protocol": protos,
            }
        )

        part_dir = config.LAKE_HIST_DIR / f"event_date={date_str}"
        part_dir.mkdir(parents=True, exist_ok=True)
        out_file = part_dir / "part-000.snappy.parquet"
        df.to_parquet(out_file, engine="pyarrow", compression="snappy", index=False)
        total_rows += n_rows

    print(f"[Seed] Generated {total_rows:,} historical rows across {days} Parquet partitions.")
    return days


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed 90-day historical Parquet lake & threat_ref.csv")
    parser.add_argument("--days", type=int, default=90, help="Number of historical days to generate")
    parser.add_argument("--rows-per-day", type=int, default=6500, help="Baseline rows per day")
    parser.add_argument("--force", action="store_true", help="Overwrite existing historical partitions")
    args = parser.parse_args()
    generate_historical_parquet(days=args.days, base_rows_per_day=args.rows_per_day, force=args.force)


if __name__ == "__main__":
    main()
