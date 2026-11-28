"""Unified Apache HBase client with Thrift (happybase) primary and REST auto-fallback.

Row Key Design (Anti-Hotspot):
    MD5(ip_address)[:3] + "#" + ip_address
    Example: "4b2#185.220.101.5"
"""

from __future__ import annotations

import base64
import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

import config

try:
    import happybase  # type: ignore
except ImportError:  # pragma: no cover
    happybase = None


def make_row_key(ip_address: str) -> str:
    """Compute deterministic salted Row Key to prevent RegionServer hotspotting."""
    prefix = hashlib.md5(ip_address.strip().encode("utf-8")).hexdigest()[:3]
    return f"{prefix}#{ip_address.strip()}"


def ip_to_subnet24(ip_address: str) -> str:
    """Convert an IPv4 address into its /24 CIDR block."""
    parts = ip_address.strip().split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "unknown/24"


def _b64_encode(value: str) -> str:
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def _b64_decode(value: str) -> str:
    return base64.b64decode(value.encode("ascii")).decode("utf-8", errors="replace")


class HBaseReputationClient:
    """Resilient client for the HBase `ip_reputation` wide-column table."""

    def __init__(
        self,
        host: str = config.HBASE_HOST,
        thrift_port: int = config.HBASE_THRIFT_PORT,
        rest_port: int = config.HBASE_REST_PORT,
        table_name: str = config.HBASE_TABLE,
        prefer_rest: bool = False,
        timeout: float = 3.0,
    ) -> None:
        self.host = host
        self.thrift_port = thrift_port
        self.rest_port = rest_port
        self.table_name = table_name
        self.prefer_rest = prefer_rest
        self.timeout = timeout
        self.rest_base_url = f"http://{self.host}:{self.rest_port}"
        self._thrift_conn: Any = None
        self._session = requests.Session()
        self._session.headers.update({"Accept": "application/json"})

    def close(self) -> None:
        if self._thrift_conn is not None:
            try:
                self._thrift_conn.close()
            except Exception:
                pass
            self._thrift_conn = None
        self._session.close()

    def _get_thrift_connection(self) -> Any:
        if self.prefer_rest or happybase is None:
            return None
        if self._thrift_conn is not None:
            return self._thrift_conn
        try:
            conn = happybase.Connection(
                host=self.host,
                port=self.thrift_port,
                timeout=int(self.timeout * 1000),
                autoconnect=True,
            )
            self._thrift_conn = conn
            return conn
        except Exception:
            self._thrift_conn = None
            return None

    def _reset_thrift(self) -> None:
        if self._thrift_conn is not None:
            try:
                self._thrift_conn.close()
            except Exception:
                pass
        self._thrift_conn = None

    def ensure_table(self) -> str:
        """Ensure the `ip_reputation` table exists with `info` and `threat` CFs."""
        conn = self._get_thrift_connection()
        if conn is not None:
            try:
                existing = {t.decode("utf-8") for t in conn.tables()}
                if self.table_name not in existing:
                    conn.create_table(
                        self.table_name,
                        {
                            config.HBASE_CF_INFO: {"max_versions": 1},
                            config.HBASE_CF_THREAT: {"max_versions": 3},
                        },
                    )
                return "thrift"
            except Exception:
                self._reset_thrift()

        # Fallback: HBase REST schema endpoint
        url = f"{self.rest_base_url}/{self.table_name}/schema"
        payload = {
            "name": self.table_name,
            "ColumnSchema": [
                {"name": config.HBASE_CF_INFO, "VERSIONS": 1},
                {"name": config.HBASE_CF_THREAT, "VERSIONS": 3},
            ],
        }
        resp = self._session.post(
            url,
            json=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            timeout=self.timeout,
        )
        if resp.status_code not in (200, 201):
            resp.raise_for_status()
        return "rest"

    def ping(self) -> Tuple[bool, str, float]:
        """Check HBase connectivity; returns (is_ok, backend, latency_ms)."""
        start = time.perf_counter()
        conn = self._get_thrift_connection()
        if conn is not None:
            try:
                _ = conn.tables()
                return True, "thrift", (time.perf_counter() - start) * 1000.0
            except Exception:
                self._reset_thrift()

        start = time.perf_counter()
        try:
            resp = self._session.get(
                f"{self.rest_base_url}/version/cluster",
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                return True, "rest", (time.perf_counter() - start) * 1000.0
        except Exception:
            pass
        return False, "unavailable", (time.perf_counter() - start) * 1000.0

    @staticmethod
    def _parse_flat_cells(raw_cells: Dict[str, str], row_key: str) -> Dict[str, Any]:
        ip = row_key.split("#", 1)[1] if "#" in row_key else row_key
        info: Dict[str, str] = {}
        threat: Dict[str, str] = {}
        for col, val in raw_cells.items():
            if ":" in col:
                cf, qual = col.split(":", 1)
                if cf == config.HBASE_CF_INFO:
                    info[qual] = val
                elif cf == config.HBASE_CF_THREAT:
                    threat[qual] = val
        return {
            "row_key": row_key,
            "src_ip": ip,
            "info": info,
            "threat": threat,
        }

    def get_ip(self, ip_address: str) -> Tuple[Optional[Dict[str, Any]], float, str]:
        """Point-lookup an IP address. Returns (record_or_none, latency_ms, backend)."""
        row_key = make_row_key(ip_address)

        conn = self._get_thrift_connection()
        if conn is not None:
            start = time.perf_counter()
            try:
                table = conn.table(self.table_name)
                raw = table.row(row_key.encode("utf-8"))
                latency_ms = (time.perf_counter() - start) * 1000.0
                if not raw:
                    return None, latency_ms, "thrift"
                decoded = {
                    k.decode("utf-8"): v.decode("utf-8", errors="replace")
                    for k, v in raw.items()
                }
                return self._parse_flat_cells(decoded, row_key), latency_ms, "thrift"
            except Exception:
                self._reset_thrift()

        # Fallback: REST API
        start = time.perf_counter()
        encoded_key = requests.utils.quote(row_key, safe="")
        url = f"{self.rest_base_url}/{self.table_name}/{encoded_key}"
        resp = self._session.get(url, timeout=self.timeout)
        latency_ms = (time.perf_counter() - start) * 1000.0
        if resp.status_code == 404:
            return None, latency_ms, "rest"
        resp.raise_for_status()
        data = resp.json()
        rows = data.get("Row", [])
        if not rows:
            return None, latency_ms, "rest"
        flat: Dict[str, str] = {}
        for cell in rows[0].get("Cell", []):
            col = _b64_decode(cell["column"])
            val = _b64_decode(cell["$"])
            flat[col] = val
        return self._parse_flat_cells(flat, row_key), latency_ms, "rest"

    def upsert_ip(
        self,
        ip_address: str,
        info_fields: Optional[Dict[str, Any]] = None,
        threat_fields: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Upsert IP reputation metadata and threat metrics into HBase."""
        row_key = make_row_key(ip_address)
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        info_payload = dict(info_fields or {})
        info_payload.setdefault("subnet", ip_to_subnet24(ip_address))

        threat_payload = dict(threat_fields or {})
        threat_payload.setdefault("updated_at", now_iso)

        flat_str: Dict[str, str] = {}
        for k, v in info_payload.items():
            if v is not None:
                flat_str[f"{config.HBASE_CF_INFO}:{k}"] = str(v)
        for k, v in threat_payload.items():
            if v is not None:
                flat_str[f"{config.HBASE_CF_THREAT}:{k}"] = str(v)

        conn = self._get_thrift_connection()
        if conn is not None:
            try:
                table = conn.table(self.table_name)
                table.put(
                    row_key.encode("utf-8"),
                    {k.encode("utf-8"): v.encode("utf-8") for k, v in flat_str.items()},
                )
                return "thrift"
            except Exception:
                self._reset_thrift()

        # Fallback: REST PUT
        url = f"{self.rest_base_url}/{self.table_name}/fakerow"
        rest_payload = {
            "Row": [
                {
                    "key": _b64_encode(row_key),
                    "Cell": [
                        {"column": _b64_encode(col), "$": _b64_encode(val)}
                        for col, val in flat_str.items()
                    ],
                }
            ]
        }
        resp = self._session.put(
            url,
            json=rest_payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return "rest"

    def batch_upsert(self, records: List[Tuple[str, Dict[str, Any], Dict[str, Any]]]) -> str:
        """Efficiently upsert multiple IP records."""
        conn = self._get_thrift_connection()
        if conn is not None:
            try:
                table = conn.table(self.table_name)
                now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                with table.batch(batch_size=200) as batch:
                    for ip, info_fields, threat_fields in records:
                        row_key = make_row_key(ip)
                        payload: Dict[bytes, bytes] = {}
                        info_copy = dict(info_fields)
                        info_copy.setdefault("subnet", ip_to_subnet24(ip))
                        threat_copy = dict(threat_fields)
                        threat_copy.setdefault("updated_at", now_iso)
                        for k, v in info_copy.items():
                            payload[f"{config.HBASE_CF_INFO}:{k}".encode("utf-8")] = str(v).encode("utf-8")
                        for k, v in threat_copy.items():
                            payload[f"{config.HBASE_CF_THREAT}:{k}".encode("utf-8")] = str(v).encode("utf-8")
                        batch.put(row_key.encode("utf-8"), payload)
                return "thrift"
            except Exception:
                self._reset_thrift()

        # Fallback: REST multi-row PUT in chunks of 100
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        url = f"{self.rest_base_url}/{self.table_name}/fakerow"
        for idx in range(0, len(records), 100):
            chunk = records[idx : idx + 100]
            rows_json = []
            for ip, info_fields, threat_fields in chunk:
                row_key = make_row_key(ip)
                cells = []
                info_copy = dict(info_fields)
                info_copy.setdefault("subnet", ip_to_subnet24(ip))
                threat_copy = dict(threat_fields)
                threat_copy.setdefault("updated_at", now_iso)
                for k, v in info_copy.items():
                    cells.append({
                        "column": _b64_encode(f"{config.HBASE_CF_INFO}:{k}"),
                        "$": _b64_encode(str(v)),
                    })
                for k, v in threat_copy.items():
                    cells.append({
                        "column": _b64_encode(f"{config.HBASE_CF_THREAT}:{k}"),
                        "$": _b64_encode(str(v)),
                    })
                rows_json.append({"key": _b64_encode(row_key), "Cell": cells})
            resp = self._session.put(
                url,
                json={"Row": rows_json},
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                timeout=max(self.timeout, 10.0),
            )
            resp.raise_for_status()
        return "rest"

    def scan_top_risks(self, limit: int = 15, scan_cap: int = 1000) -> Tuple[List[Dict[str, Any]], str]:
        """Scan up to `scan_cap` rows and return top-N highest risk_score records."""
        rows_out: List[Dict[str, Any]] = []
        backend = "thrift"

        conn = self._get_thrift_connection()
        if conn is not None:
            try:
                table = conn.table(self.table_name)
                for rk_bytes, raw in table.scan(limit=scan_cap):
                    rk = rk_bytes.decode("utf-8", errors="replace")
                    decoded = {
                        k.decode("utf-8"): v.decode("utf-8", errors="replace")
                        for k, v in raw.items()
                    }
                    rows_out.append(self._parse_flat_cells(decoded, rk))
                rows_out.sort(
                    key=lambda r: int(r["threat"].get("risk_score", "0") or 0),
                    reverse=True,
                )
                return rows_out[:limit], backend
            except Exception:
                self._reset_thrift()

        # Fallback: REST scanner
        backend = "rest"
        scanner_resp = self._session.put(
            f"{self.rest_base_url}/{self.table_name}/scanner",
            json={"batch": scan_cap},
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            timeout=self.timeout,
        )
        scanner_resp.raise_for_status()
        scanner_url = scanner_resp.headers.get("Location")
        if not scanner_url:
            return [], backend
        try:
            data_resp = self._session.get(scanner_url, timeout=max(self.timeout, 8.0))
            if data_resp.status_code == 200:
                payload = data_resp.json()
                for row in payload.get("Row", []):
                    rk = _b64_decode(row["key"])
                    flat = {
                        _b64_decode(c["column"]): _b64_decode(c["$"])
                        for c in row.get("Cell", [])
                    }
                    rows_out.append(self._parse_flat_cells(flat, rk))
        finally:
            try:
                self._session.delete(scanner_url, timeout=self.timeout)
            except Exception:
                pass

        rows_out.sort(
            key=lambda r: int(r["threat"].get("risk_score", "0") or 0),
            reverse=True,
        )
        return rows_out[:limit], backend


if __name__ == "__main__":
    client = HBaseReputationClient()
    ok, backend, ms = client.ping()
    print(f"HBase ping: ok={ok}, backend={backend}, latency={ms:.2f} ms")
    client.close()
