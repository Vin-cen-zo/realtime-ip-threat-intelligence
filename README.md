# Real-Time IP Threat Intelligence & Network Security Analytics Platform

[![Architecture](https://img.shields.io/badge/Architecture-5--Layer%20Big%20Data-blue.svg)](#system-architecture)
[![Kafka](https://img.shields.io/badge/Ingestion-Apache%20Kafka%204.3.1%20KRaft-orange.svg)](https://kafka.apache.org/)
[![Spark](https://img.shields.io/badge/Processing-Apache%20Spark%204.2.0-E25A1C.svg)](https://spark.apache.org/)
[![Hive](https://img.shields.io/badge/Batch%20OLAP-Apache%20Hive%204.2.1-yellow.svg)](https://hive.apache.org/)
[![HBase](https://img.shields.io/badge/Storage-Apache%20HBase%202.6.7-red.svg)](https://hbase.apache.org/)
[![Dashboard](https://img.shields.io/badge/Serving-Streamlit%20%2B%20Plotly-FF4B4B.svg)](https://streamlit.io/)

A 5-layer hybrid Big Data platform engineered to ingest, process, store, and analyze network security logs and IP threat reputations in real-time and batch modes.

---

## Problem Background & Big Data Justification (4V)

Conventional RDBMS engines fail under SOC cyber-threat workloads due to B-Tree write locking contention during bursts, lookup latency degradation beyond `< 10 ms` across tens of millions of rows, and lack of native stateful streaming windows.

This platform addresses all **4V Big Data dimensions**:
1. **Volume**: Designed for 35M logs/day (~7 GB/day raw, ~2.55 TB/year), stored as Snappy-compressed, date-partitioned Parquet (~36% storage savings).
2. **Velocity**: 400–800 EPS baseline with burst tolerance up to 15,000–25,000 EPS buffered via Kafka KRaft.
3. **Variety**: Combines semi-structured JSON syslog streams, wide-column IP reputation profiles, and CVE threat reference catalogs.
4. **Veracity**: Handles out-of-order packets via 2-minute Spark watermarks, checkpointed zero-data-loss recovery, and UDP mitigation diagnostics.

---

## System Architecture (5-Layer Lambda Model)

```mermaid
flowchart LR
    subgraph L1["1. Ingestion Layer"]
        P["producer.py"] --> K["Apache Kafka 4.3.1 (KRaft)<br/>Topic: access_logs (3 partitions, key: src_ip)"]
    end

    subgraph L2["2. Processing Layer"]
        SS["Spark Structured Streaming 4.2.0<br/>1m window, 2m watermark, >20 BF/m"]
        BE["Apache Hive 4.2.1 (Tez) & Spark SQL<br/>OLAP Joins & 4-Level Batch ETL"]
    end

    subgraph L3["3. Storage Layer"]
        HB[("Apache HBase 2.6.7<br/>Table: ip_reputation<br/>RowKey: MD5[:3]#IP (<10 ms)")]
        DL[("Parquet Data Lake (Snappy)<br/>Partitioned by event_date")]
    end

    subgraph L4["4. Serving Layer"]
        SV[("Serving Views<br/>data/serving/*.parquet & *.json")]
    end

    subgraph L5["5. Visualization Layer"]
        UI["Streamlit + Plotly SOC Dashboard<br/>5 Interactive Tabs (:8501)"]
    end

    K --> SS
    SS -->|"foreachBatch (5s)"| HB
    SS -->|"append (15s) + checkpoint"| DL
    SS --> SV
    DL --> BE
    BE --> SV
    HB -->|"Thrift :9090 / REST :8080"| UI
    SV --> UI
```

---

## Repository Structure

```text
realtime-ip-threat-intelligence/
├── config.py                     # Centralized paths, endpoints, & thresholds
├── docker-compose.yml            # Kafka 4.3.1 (KRaft) + Hive 4.2.1 (Tez) with heap caps
├── requirements.txt              # Unified Python 3.12 dependencies
├── data/ref/threat_ref.csv       # Threat severity & CVE reference catalog
├── ingestion/
│   └── producer.py               # Normal, burst, and CSV replay Kafka producer
├── storage/
│   ├── hbase_client.py           # Anti-hotspot MD5[:3]#IP client (Thrift + REST fallback)
│   ├── init_hbase.py             # Creates `ip_reputation` & seeds 603 initial IPs
│   ├── seed_historical.py        # Generates 90-day partitioned Parquet Data Lake
│   └── hive_ddl.sql              # External Hive tables & Q1-Q3 OLAP verification queries
├── processing/
│   ├── streaming/stream_pipeline.py  # 3 concurrent Spark Structured Streaming queries
│   └── batch/batch_etl.py            # Spark SQL 4-level analytics & forecast evaluation
├── serving/
│   ├── app.py                    # 5-tab Streamlit + Plotly SOC Dashboard
│   └── Dockerfile                # Optional containerized dashboard
└── scripts/
    ├── start_all.sh              # Idempotent startup for all 5 layers
    ├── stop_all.sh               # Graceful shutdown for all services
    ├── health_check.py           # Automated 5-layer connectivity & RAM check
    └── demo_attack.sh            # Live Brute-Force attack trigger (default: 203.0.113.99)
```

---

## Quickstart (Hybrid VM Deployment — 10 GB RAM / 6 vCPU)

### 1. Environment Setup
```bash
git clone https://github.com/Vin-cen-zo/realtime-ip-threat-intelligence.git
cd realtime-ip-threat-intelligence
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 2. Launch All 5 Layers
```bash
chmod +x scripts/*.sh
./scripts/start_all.sh
```

### 3. Verify Health & Trigger Live Demo Escalation
```bash
.venv/bin/python scripts/health_check.py
./scripts/demo_attack.sh 203.0.113.99
```

### Service Endpoints
- **Streamlit SOC Dashboard**: `http://localhost:8501`
- **HBase Master Web UI**: `http://localhost:16010`
- **HiveServer2 Web UI**: `http://localhost:10002`
- **Kafka KRaft Broker**: `localhost:9092` (topic: `access_logs`)
