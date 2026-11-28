"""Apache Kafka KRaft Producer for Real-Time Network Security Logs.

Supports three operational modes:
- normal : Continuous realistic SOC traffic (default 50 EPS)
- burst  : Targeted Brute-Force attack simulation against a specific `--burst-ip`
- replay : Replays historical CSV records into Kafka
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from confluent_kafka import Producer
from confluent_kafka.admin import AdminClient, NewTopic

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config

RUNNING = True


def _handle_signal(_signum: int, _frame: object) -> None:
    global RUNNING
    RUNNING = False


def ensure_topic_exists(bootstrap_servers: str, topic: str, partitions: int, retention_ms: int) -> None:
    """Create the Kafka topic with the required partition count and retention if missing."""
    admin = AdminClient({"bootstrap.servers": bootstrap_servers})
    metadata = admin.list_topics(timeout=10)
    if topic in metadata.topics:
        return
    new_topic = NewTopic(
        topic=topic,
        num_partitions=partitions,
        replication_factor=1,
        config={"retention.ms": str(retention_ms)},
    )
    futures = admin.create_topics([new_topic])
    for t_name, fut in futures.items():
        try:
            fut.result()
            print(f"[Kafka] Created topic '{t_name}' ({partitions} partitions, retention={retention_ms}ms).")
        except Exception as exc:
            if "TOPIC_ALREADY_EXISTS" not in str(exc):
                print(f"[Kafka] Topic creation notice for '{t_name}': {exc}")


def build_normal_event(rng: random.Random) -> Dict[str, object]:
    """Generate a single realistic network security log event."""
    categories = ["Brute-Force", "DDoS", "Port-Scan", "SQL-Injection", "Bot-Scraping", "Normal"]
    weights = [0.35, 0.16, 0.14, 0.08, 0.10, 0.17]
    cat = rng.choices(categories, weights=weights, k=1)[0]

    attacker_pool = [
        "185.220.101.5",
        "185.220.101.19",
        "45.155.205.233",
        "45.155.205.52",
        "103.152.118.77",
        "91.134.208.42",
        "141.98.10.12",
        "178.128.45.90",
    ]
    normal_pool = [f"104.24.1.{i}" for i in range(10, 60)]

    if cat == "Brute-Force":
        src_ip = rng.choice(attacker_pool)
        protocol = rng.choices(["tcp", "http", "https"], weights=[0.65, 0.20, 0.15])[0]
        port = rng.choice([22, 3389, 80, 443])
        action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.85, 0.10, 0.05])[0]
        size = rng.randint(150, 460)
    elif cat == "DDoS":
        src_ip = rng.choice(attacker_pool)
        protocol = rng.choices(["udp", "tcp", "http"], weights=[0.62, 0.25, 0.13])[0]
        port = rng.choice([53, 123, 80, 443])
        if protocol == "udp":
            action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.40, 0.48, 0.12])[0]
        else:
            action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.68, 0.24, 0.08])[0]
        size = rng.randint(512, 4096)
    elif cat == "Port-Scan":
        src_ip = rng.choice(attacker_pool + normal_pool[:10])
        protocol = rng.choice(["tcp", "udp"])
        port = rng.choice([21, 22, 23, 80, 443, 3306, 8080])
        action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.35, 0.45, 0.20])[0]
        size = rng.randint(64, 220)
    elif cat == "SQL-Injection":
        src_ip = rng.choice(attacker_pool)
        protocol = rng.choice(["http", "https"])
        port = rng.choice([80, 443, 8080])
        action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.78, 0.16, 0.06])[0]
        size = rng.randint(320, 1800)
    elif cat == "Bot-Scraping":
        src_ip = rng.choice(attacker_pool + normal_pool[:15])
        protocol = rng.choice(["http", "https"])
        port = rng.choice([80, 443])
        action = rng.choices(["BLOCKED", "CHALLENGED", "MONITORED"], weights=[0.25, 0.50, 0.25])[0]
        size = rng.randint(240, 1200)
    else:
        src_ip = rng.choice(normal_pool)
        protocol = rng.choice(["https", "http", "tcp", "udp"])
        port = rng.choice([443, 80, 22, 53])
        action = "MONITORED"
        size = rng.randint(128, 2048)

    return {
        "src_ip": src_ip,
        "port": port,
        "category": cat,
        "bytes": size,
        "action": action,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
        "gateway": rng.choice(config.GATEWAYS),
        "protocol": protocol,
    }


def build_burst_event(target_ip: str, rng: random.Random) -> Dict[str, object]:
    """Generate a targeted Brute-Force event to trigger live Spark->HBase escalation."""
    return {
        "src_ip": target_ip,
        "port": 22,
        "category": "Brute-Force",
        "bytes": rng.randint(210, 340),
        "action": "CHALLENGED",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
        "gateway": rng.choice(["GW-01", "GW-03"]),
        "protocol": "tcp",
    }


def run_producer(
    mode: str,
    rate: int,
    duration: int,
    burst_ip: str,
    burst_count: int,
    csv_path: str | None,
) -> None:
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    ensure_topic_exists(
        config.KAFKA_BOOTSTRAP_SERVERS,
        config.KAFKA_TOPIC,
        config.KAFKA_PARTITIONS,
        config.KAFKA_RETENTION_MS,
    )

    producer = Producer(
        {
            "bootstrap.servers": config.KAFKA_BOOTSTRAP_SERVERS,
            "linger.ms": 20,
            "batch.size": 32768,
            "compression.type": "snappy",
        }
    )

    rng = random.Random()
    sent = 0
    start_time = time.time()

    try:
        if mode == "burst":
            print(
                f"[Producer] Launching Brute-Force burst: target={burst_ip}, "
                f"events={burst_count}, rate={rate} EPS -> topic '{config.KAFKA_TOPIC}'"
            )
            interval = 1.0 / max(1, rate)
            for _ in range(burst_count):
                if not RUNNING:
                    break
                ev = build_burst_event(burst_ip, rng)
                producer.produce(
                    topic=config.KAFKA_TOPIC,
                    key=str(ev["src_ip"]).encode("utf-8"),
                    value=json.dumps(ev).encode("utf-8"),
                )
                producer.poll(0)
                sent += 1
                time.sleep(interval)
            producer.flush(10)
            elapsed = time.time() - start_time
            print(f"[Producer] Burst complete: sent={sent} events in {elapsed:.2f}s.")
            return

        if mode == "replay":
            if not csv_path or not Path(csv_path).exists():
                raise FileNotFoundError(f"Replay CSV not found: {csv_path}")
            print(f"[Producer] Replaying CSV '{csv_path}' at {rate} EPS...")
            interval = 1.0 / max(1, rate)
            with Path(csv_path).open("r", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    if not RUNNING:
                        break
                    ev = {
                        "src_ip": row.get("src_ip", "10.0.0.1"),
                        "port": int(row.get("port", 80)),
                        "category": row.get("category", "Normal"),
                        "bytes": int(row.get("bytes", 256)),
                        "action": row.get("action", "MONITORED"),
                        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
                        "gateway": row.get("gateway", "GW-01"),
                        "protocol": row.get("protocol", "tcp"),
                    }
                    producer.produce(
                        topic=config.KAFKA_TOPIC,
                        key=str(ev["src_ip"]).encode("utf-8"),
                        value=json.dumps(ev).encode("utf-8"),
                    )
                    producer.poll(0)
                    sent += 1
                    if sent % 500 == 0:
                        print(f"[Producer] Replayed {sent} events...")
                    time.sleep(interval)
            producer.flush(10)
            print(f"[Producer] Replay complete: sent={sent} events.")
            return

        # Default: continuous normal mode
        print(
            f"[Producer] Streaming normal SOC traffic at {rate} EPS "
            f"(duration={'infinite' if duration == 0 else f'{duration}s'}) -> '{config.KAFKA_TOPIC}'"
        )
        batch_interval = 0.2
        events_per_tick = max(1, int(round(rate * batch_interval)))
        last_log = start_time

        while RUNNING:
            tick_start = time.time()
            if duration > 0 and (tick_start - start_time) >= duration:
                break
            for _ in range(events_per_tick):
                ev = build_normal_event(rng)
                producer.produce(
                    topic=config.KAFKA_TOPIC,
                    key=str(ev["src_ip"]).encode("utf-8"),
                    value=json.dumps(ev).encode("utf-8"),
                )
                sent += 1
            producer.poll(0)

            now = time.time()
            if now - last_log >= 10.0:
                actual_eps = sent / max(0.001, now - start_time)
                print(f"[Producer] Total sent={sent:,} | avg={actual_eps:.1f} EPS")
                last_log = now

            sleep_time = batch_interval - (time.time() - tick_start)
            if sleep_time > 0:
                time.sleep(sleep_time)
    finally:
        producer.flush(10)
        print(f"[Producer] Stopped cleanly. Total sent={sent:,}.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Kafka KRaft producer for network security logs")
    parser.add_argument("--mode", choices=["normal", "burst", "replay"], default="normal")
    parser.add_argument("--rate", type=int, default=40, help="Target events per second (EPS)")
    parser.add_argument("--duration", type=int, default=0, help="Duration in seconds (0 = continuous)")
    parser.add_argument("--burst-ip", type=str, default=config.DEMO_TARGET_IP, help="Target IP for burst mode")
    parser.add_argument("--burst-count", type=int, default=60, help="Number of events in burst mode")
    parser.add_argument("--csv", type=str, default=None, help="CSV file path for replay mode")
    args = parser.parse_args()
    run_producer(
        mode=args.mode,
        rate=args.rate,
        duration=args.duration,
        burst_ip=args.burst_ip,
        burst_count=args.burst_count,
        csv_path=args.csv,
    )


if __name__ == "__main__":
    main()
