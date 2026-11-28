"""Initialize HBase `ip_reputation` table and seed 603 initial IP threat profiles.

Distribution aligns with empirical SOC findings:
- 32 BLOCKED IPs (including clustered /24 subnets 185.220.101.0/24 and 45.155.205.0/24)
- 63 CHALLENGED IPs
- 508 MONITORED IPs
Total: 603 IPs. Demo target IP (203.0.113.99) is intentionally omitted so live escalation
is clearly observable during the real-time demo.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from storage.hbase_client import HBaseReputationClient, ip_to_subnet24

COUNTRIES = ["RU", "CN", "NL", "US", "DE", "SG", "BR", "UA", "FR", "ID", "KR", "VN"]
ASNS = [
    "AS205100",
    "AS49505",
    "AS14061",
    "AS16276",
    "AS4134",
    "AS9009",
    "AS24940",
    "AS16509",
    "AS15169",
    "AS7713",
]
ENTITY_TYPES = ["Tor-Exit-Node", "DataCenter", "VPN-Proxy", "Botnet-Host", "Residential"]


def build_seed_records(seed: int = 42) -> List[Tuple[str, Dict[str, Any], Dict[str, Any]]]:
    """Generate deterministic 603 initial IP reputation profiles."""
    rng = random.Random(seed)
    records: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []
    used_ips = {config.DEMO_TARGET_IP}

    def _add(ip: str, action: str, score: int, category: str, attempts: int, entity: str, country: str, asn: str) -> None:
        used_ips.add(ip)
        records.append(
            (
                ip,
                {
                    "country": country,
                    "asn": asn,
                    "entity_type": entity,
                    "subnet": ip_to_subnet24(ip),
                },
                {
                    "risk_score": score,
                    "category": category,
                    "last_action": action,
                    "attempts_1m": attempts,
                },
            )
        )

    # 1. Clustered high-risk /24 subnets (guaranteed /24 isolation recommendations)
    for host in (5, 19, 34, 48, 72, 101, 144, 188):
        _add(
            f"185.220.101.{host}",
            "BLOCKED",
            rng.randint(88, 99),
            "Brute-Force",
            rng.randint(35, 120),
            "Tor-Exit-Node",
            "NL",
            "AS205100",
        )

    for host in (14, 52, 89, 117, 163, 204, 233):
        _add(
            f"45.155.205.{host}",
            "BLOCKED",
            rng.randint(87, 98),
            rng.choice(["Brute-Force", "DDoS"]),
            rng.randint(28, 110),
            "DataCenter",
            "RU",
            "AS49505",
        )

    # Known Topic 11 / 12 attacker IP
    _add(
        "103.152.118.77",
        "BLOCKED",
        93,
        "Brute-Force",
        64,
        "VPN-Proxy",
        "SG",
        "AS14061",
    )

    # Remaining BLOCKED IPs up to 32 total
    while sum(1 for _, _, t in records if t["last_action"] == "BLOCKED") < 32:
        ip = f"{rng.choice([91, 103, 141, 178, 194])}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        if ip in used_ips:
            continue
        _add(
            ip,
            "BLOCKED",
            rng.randint(85, 97),
            rng.choice(["Brute-Force", "DDoS", "SQL-Injection"]),
            rng.randint(25, 95),
            rng.choice(["Tor-Exit-Node", "DataCenter", "Botnet-Host"]),
            rng.choice(COUNTRIES[:6]),
            rng.choice(ASNS[:6]),
        )

    # 2. 63 CHALLENGED IPs (score 60-84)
    challenged_count = 0
    while challenged_count < 63:
        ip = f"{rng.choice([5, 37, 80, 118, 162, 198])}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        if ip in used_ips:
            continue
        _add(
            ip,
            "CHALLENGED",
            rng.randint(60, 84),
            rng.choice(["Port-Scan", "DDoS", "Bot-Scraping", "Brute-Force"]),
            rng.randint(10, 24),
            rng.choice(["VPN-Proxy", "DataCenter", "Botnet-Host"]),
            rng.choice(COUNTRIES),
            rng.choice(ASNS),
        )
        challenged_count += 1

    # 3. 508 MONITORED IPs (score 10-59)
    monitored_count = 0
    while monitored_count < 508:
        ip = f"{rng.choice([14, 36, 66, 104, 114, 172, 202])}.{rng.randint(1, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
        if ip in used_ips:
            continue
        _add(
            ip,
            "MONITORED",
            rng.randint(10, 59),
            rng.choice(["Normal", "Port-Scan", "Bot-Scraping"]),
            rng.randint(1, 12),
            rng.choice(["Residential", "DataCenter", "VPN-Proxy"]),
            rng.choice(COUNTRIES),
            rng.choice(ASNS),
        )
        monitored_count += 1

    return records


def main() -> None:
    client = HBaseReputationClient()
    try:
        table_backend = client.ensure_table()
        print(f"[HBase] Table '{config.HBASE_TABLE}' ready via {table_backend}.")

        records = build_seed_records()
        write_backend = client.batch_upsert(records)
        print(f"[HBase] Seeded {len(records)} IP reputation profiles via {write_backend}.")

        sample_ip = "185.220.101.5"
        rec, latency_ms, read_backend = client.get_ip(sample_ip)
        print(
            f"[HBase] Verification lookup {sample_ip}: "
            f"found={rec is not None}, latency={latency_ms:.2f} ms, backend={read_backend}"
        )
    finally:
        client.close()


if __name__ == "__main__":
    main()
