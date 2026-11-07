# Storage Layer: NoSQL Point-Lookup & Columnar Lake

This module manages the physical storage schemas across both real-time operational storage (HBase) and long-term analytical storage (Parquet).

## Components
- `hbase_schema.py`: Automated table creation and column family initialization for HBase via Thrift.
  - Table: `ip_reputation`
  - Column Families: `info`, `threat`, `stats`
- `parquet_catalog.sql`: External table DDL definitions with date partitioning (`date=YYYY-MM-DD`) and Snappy compression.
