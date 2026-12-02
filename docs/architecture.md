# System Architecture & Technical Specifications

## 1. Overview
The **Real-Time IP Threat Intelligence & Network Security Analytics Platform** implements a 5-layer Lambda Big Data architecture for Security Operations Centers (SOC), combining low-latency real-time threat blocking (`< 15s` end-to-end escalation, `< 10 ms` IP lookup) with historical batch OLAP and 4-level security analytics.

## 2. Deployment Topology (Hybrid VM — 8 GB RAM / 6 vCPU)
- **Docker**: Apache Kafka `4.3.1` (KRaft mode, `-Xmx512m`, `mem_limit: 900m`).
- **Native Ubuntu VM**: Apache HBase `2.6.7` (OpenJDK 8, `HBASE_HEAPSIZE=1024`, Thrift `:9090`, REST `:8080`, Master UI `:16010`) and a unified Python `3.12` `.venv` (OpenJDK 17) running Apache Spark `4.2.0` (Structured Streaming & Batch SQL), Kafka Producer, and Streamlit + Plotly (`:8501`).
- **Measured Footprint**: `3.12–3.48 GiB / 7.75 GiB` RAM under normal 5-layer operation (`4.4 GiB` peak at `10,000 EPS`, zero OOM).

## 3. 5-Layer Specifications & Data Contracts

### Layer 1: Ingestion (`Apache Kafka 4.3.1 KRaft`)
- **Topic**: `access_logs` (`3` partitions, 7-day retention `604800000 ms`, Snappy producer compression).
- **Partition Key**: `src_ip` guarantees per-IP ordering across partitions.
- **JSON Event Schema**: `src_ip`, `port`, `category`, `bytes`, `action`, `timestamp`, `gateway`, `protocol`.

### Layer 2: Processing (`Apache Spark 4.2.0 — Structured Streaming & Batch SQL`)
- **Streaming (`processing/streaming/stream_pipeline.py`)**:
  - `raw_datalake`: 15s `append` trigger, Snappy Parquet partitioned by `event_date`, checkpointed at `data/chk/raw_datalake/`.
  - `minute_metrics`: 1-minute tumbling window + 2-minute watermark, 5s `update` trigger via `foreachBatch` → `data/serving/live_per_minute.parquet` & `live_metrics.json`.
  - `bruteforce_alerts`: filters `category == "Brute-Force"`, `attempts > 20/min`, 5s `update` trigger via `foreachBatch` → live HBase upsert (`last_action="BLOCKED"`, `risk_score >= 90`) & `data/serving/live_alerts.parquet`.
- **Batch (`processing/batch/batch_etl.py`)**:
  - Unions `data/lake/historical` + `data/lake/access_logs`, joins `data/ref/threat_ref.csv`, and writes lightweight Serving Views for Descriptive, Diagnostic (UDP funnel), Predictive (14-day holdout Random Forest vs Naive MAE), and Prescriptive (`BLOCK`/`CHALLENGE`/`MONITOR` + `/24` subnet isolation) analytics.
  - *Architectural Note*: Apache Hive was consolidated into PySpark 4.2.0 SQL to eliminate Layer 2 redundancy (supported by Topic 10 benchmark: Spark SQL `0.61 s` vs Hive `6.79 s` on 10M rows, saving `> 1 GiB` RAM).

### Layer 3: Storage (`Apache HBase 2.6.7` + `Parquet Data Lake`)
- **HBase Table**: `ip_reputation`
  - **Row Key**: `MD5(src_ip)[:3] + "#" + src_ip` (deterministic salt prevents RegionServer hotspotting).
  - **Column Family `info`**: `country`, `asn`, `entity_type`, `subnet`.
  - **Column Family `threat`**: `risk_score`, `category`, `last_action`, `attempts_1m`, `updated_at`.
  - **Client Resilience**: `storage/hbase_client.py` uses Thrift (`happybase`, median `2.36 ms`) as primary and falls back automatically to HBase REST API (`:8080`, median `6.79 ms`).
- **Parquet Data Lake**: Spark SQL-optimized scalar types (`STRING`, `INT`, `BIGINT`), partitioned by `event_date STRING`, compressed with `snappy`.

### Layer 4 & Layer 5: Serving Views & Streamlit (Web Framework) + Plotly (Interactive Charting)
- Streamlit reads pre-computed Parquet/JSON from `data/serving/` (`@st.cache_data(ttl=5/60)`), renders interactive charts via Plotly, and executes live `< 10 ms` HBase point-lookups on Tab 2.
