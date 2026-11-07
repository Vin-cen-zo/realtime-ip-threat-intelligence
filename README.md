# Real-Time IP Threat Intelligence & Network Security Analytics Platform

[![Architecture](https://img.shields.io/badge/Architecture-5--Layer%20Big%20Data-blue.svg)](#system-architecture)
[![License](https://img.shields.io/badge/License-Apache%202.0-green.svg)](LICENSE)
[![Kafka](https://img.shields.io/badge/Ingestion-Apache%20Kafka-orange.svg)](https://kafka.apache.org/)
[![Spark](https://img.shields.io/badge/Processing-Apache%20Spark-E25A1C.svg)](https://spark.apache.org/)
[![HBase](https://img.shields.io/badge/Storage-Apache%20HBase-red.svg)](https://hbase.apache.org/)
[![Dashboard](https://img.shields.io/badge/Serving-Streamlit-FF4B4B.svg)](https://streamlit.io/)

A distributed, enterprise-scale Big Data platform engineered to ingest, process, store, and analyze massive streams of network connection logs and security events in real-time and batch modes.

---

## 📌 Problem Background & Big Data Justification (4V)

Conventional Relational Database Management Systems (RDBMS) fail under cyber-threat scenarios due to:
- **Write Saturation**: Inability to sustain ingestion rates exceeding 15,000–25,000 Events Per Second (EPS) during DDoS / Botnet attacks without locking contention.
- **Latency Violation**: Index degradation across tens of millions of rows breaks sub-5ms firewall point-lookup SLAs.
- **Lack of In-Stream Stateful Windowing**: High database load when running periodic queries to compute sliding time-window aggregations.

This system is built from first principles around the **4V Big Data model**:
1. **Volume**: Scaled for 35 Million logs/day (~7 GB/day raw, ~2.55 TB/year).
2. **Velocity**: 400–800 EPS steady state with elastic tolerance up to 25,000 EPS during attack bursts.
3. **Variety**: Hybrid ingestion of semi-structured syslog JSON, structured IP reputation profiles, and raw attack payloads.
4. **Veracity**: Mitigation of UDP IP spoofing, de-duplication, and filtering automated internal monitoring false-positives.

---

## 🏗️ System Architecture (5-Layer Model)

```mermaid
flowchart LR
    subgraph L1["1. Ingestion Layer"]
        A["Network Gateways & Syslog"] --> K["Apache Kafka<br/>(Topic: auth-events)"]
    end

    subgraph L2["2. Storage Layer"]
        HB[("Apache HBase<br/>(NoSQL Wide-Column)<br/>Point-Lookup < 5ms")]
        DL[("Data Lake Storage<br/>(Parquet - Date Partitioned)<br/>High Compression Ratio")]
    end

    subgraph L3["3. Processing Layer"]
        SS["Spark Structured Streaming<br/>(Real-Time Sliding Windows)"]
        SP["Apache Spark SQL / Hive on Tez<br/>(Batch Historical OLAP & Joins)"]
    end

    subgraph L4["4. Serving & Analytics"]
        D["Streamlit Interactive Dashboard<br/>(Threat Metrics & Visualizations)"]
    end

    K --> SS
    K --> DL
    SS --> HB
    DL --> SP
    HB --> D
    SP --> D
```

| Layer | Technology | Primary Function |
| :--- | :--- | :--- |
| **Ingestion** | Apache Kafka & Zookeeper | Buffer bursts up to 25k EPS with zero packet loss |
| **Storage** | Apache HBase & Parquet | Sub-5ms IP point-lookups & columnar historical storage |
| **Processing (Stream)** | Spark Structured Streaming | Real-time sliding window aggregation (e.g., brute-force detection) |
| **Processing (Batch)** | Hive on Tez & Spark SQL | Multi-million row OLAP aggregations and threat reference joins |
| **Serving / UI** | Streamlit & Plotly | Real-time security metrics dashboard and funnel analytics |

---

## 📂 Repository Structure

```text
realtime-ip-threat-intelligence/
├── docker-compose.yml       # Multi-container orchestration (Kafka, HBase, Hive, Dashboard)
├── requirements.txt         # Python library dependencies
├── docs/                    # Architecture diagrams, benchmark reports, and ADRs
│   └── architecture.md      # Detailed architectural specifications
├── ingestion/               # Log generation agents and Kafka producers
│   ├── producer.py          # Real-time event streaming to Kafka
│   └── gen_events.py        # Synthetic multi-attribute network log generator
├── storage/                 # Data Lake and NoSQL schema definitions
│   ├── hbase_schema.py      # HappyBase table creation & column families
│   └── parquet_catalog.sql  # Partitioned columnar table DDL
├── processing/              # Stream and batch compute engines
│   ├── streaming/           # Spark Structured Streaming stateful jobs
│   └── batch/               # Hive / PySpark benchmark queries & ETL
└── serving/                 # Visualization and dashboard layer
    ├── app.py               # Streamlit interactive application
    └── Dockerfile           # Dashboard container image definition
```

---

## 🚀 Quickstart Guide

### 1. Prerequisites
- Docker Engine & Docker Compose v2+
- Python 3.10+ (Recommended Python 3.12 with OpenJDK 17)
- Minimum 8 GB RAM (16 GB recommended for full cluster emulation)

### 2. Environment Setup
```bash
# Clone the repository
git clone https://github.com/<your-username>/realtime-ip-threat-intelligence.git
cd realtime-ip-threat-intelligence

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: .\venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Launch Cluster Services
```bash
docker compose up -d
```
Verify all services are healthy:
- **Hive Server UI**: `http://localhost:10002`
- **HBase Master UI**: `http://localhost:16010`
- **Streamlit Dashboard**: `http://localhost:8501`

---

## 📊 Benchmark Highlights & Empirical Findings
- **Columnar Efficiency**: Parquet achieves **~2.7x acceleration** over raw text in analytical aggregations and **~36% disk compression**.
- **Lookup Latency**: HBase delivers consistent **sub-5 millisecond response** for firewall IP validation queries under concurrent reads.

---

## 📜 License
This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.
