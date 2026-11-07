# System Architecture & Technical Specifications

## 1. Overview
The **Real-Time IP Threat Intelligence & Network Security Analytics Platform** is designed for Security Operations Centers (SOC) to ingest, correlate, store, and display massive volumes of network connection and authentication events.

## 2. 5-Layer Architectural Breakdown

### 2.1 Ingestion Layer
- **Component**: Apache Kafka & Zookeeper
- **Topic**: `auth-events`
- **Partitioning Strategy**: Partitioned by `source_ip` hash to ensure strict event ordering per client and prevent race conditions in sliding-window rate tracking.
- **Backpressure**: Decouples network ingress from downstream compute engines.

### 2.2 Storage Layer
- **NoSQL Fast Layer (Apache HBase)**:
  - Table: `ip_reputation`
  - Column Families: `info` (ASN, country), `threat` (risk score, category), `stats` (failed attempts count).
  - RowKey Design: Reverse IP or hash-prefixed IP to prevent region server hot-spotting.
- **Data Lake Historical Layer (HDFS / Parquet)**:
  - Partitioning: `date=YYYY-MM-DD`
  - Compression: Snappy columnar compression.

### 2.3 Processing Layer
- **Streaming Engine**: Spark Structured Streaming
  - Sliding Window: 5-minute window with 1-minute slide.
  - Trigger condition: Threshold > 5 failed authentications per window flags an active brute-force attack and updates HBase reputation in real-time.
- **Batch Engine**: Apache Hive (Tez) & Spark SQL
  - Multi-table OLAP aggregations.
  - Periodic enrichment joins with threat intelligence reference tables.

### 2.4 Serving & Dashboard Layer
- **Component**: Streamlit & Plotly
- Dual query pipeline:
  1. Low-latency point lookups via HappyBase (HBase Thrift).
  2. Aggregated trend queries via Spark SQL / Parquet cache.
