# Processing Layer: Spark Streaming & Batch OLAP

This layer houses both real-time stream analytics and batch aggregation workloads.

## Subdirectories
- `streaming/`:
  - Spark Structured Streaming pipelines reading from Kafka topic `auth-events`.
  - Stateful 5-minute sliding window aggregations for brute-force login attack detection.
  - Sinks anomaly outputs directly into HBase table `ip_reputation`.
- `batch/`:
  - PySpark and Hive SQL benchmark queries for multi-million row historical logs.
  - Broadcast joins with threat reference tables.
