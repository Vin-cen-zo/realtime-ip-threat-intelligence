-- =============================================================================
-- Apache Hive 4.2.1 External Tables over Spark Snappy Parquet Data Lake
-- Mounted container path: /data (host: ./data)
-- =============================================================================

CREATE DATABASE IF NOT EXISTS netsec;
USE netsec;

-- 1. Live Streaming Data Lake (written by Spark Structured Streaming)
CREATE EXTERNAL TABLE IF NOT EXISTS access_logs_live (
    src_ip      STRING,
    port        INT,
    category    STRING,
    bytes       BIGINT,
    action      STRING,
    `timestamp` STRING,
    gateway     STRING,
    protocol    STRING
)
PARTITIONED BY (event_date STRING)
STORED AS PARQUET
LOCATION '/data/lake/access_logs';

-- 2. Historical 90-Day Data Lake
CREATE EXTERNAL TABLE IF NOT EXISTS access_logs_hist (
    src_ip      STRING,
    port        INT,
    category    STRING,
    bytes       BIGINT,
    action      STRING,
    `timestamp` STRING,
    gateway     STRING,
    protocol    STRING
)
PARTITIONED BY (event_date STRING)
STORED AS PARQUET
LOCATION '/data/lake/historical';

-- 3. Threat Intelligence & CVE Reference Catalog
CREATE EXTERNAL TABLE IF NOT EXISTS threat_ref (
    category          STRING,
    severity          STRING,
    base_risk_score   INT,
    ref_cve           STRING,
    mitigation_policy STRING
)
ROW FORMAT DELIMITED
FIELDS TERMINATED BY ','
STORED AS TEXTFILE
LOCATION '/data/ref'
TBLPROPERTIES ('skip.header.line.count'='1');

-- Discover Parquet date partitions automatically
MSCK REPAIR TABLE access_logs_live;
MSCK REPAIR TABLE access_logs_hist;

-- =============================================================================
-- Verification OLAP Queries (Q1 - Q3)
-- =============================================================================

-- Q1: Partition-pruned daily volume (last 7 days from historical + live)
SELECT event_date, COUNT(*) AS total_events, SUM(bytes) AS total_bytes
FROM access_logs_hist
GROUP BY event_date
ORDER BY event_date DESC
LIMIT 7;

-- Q2: Attack category & mitigation action distribution on live streaming lake
SELECT category, action, COUNT(*) AS event_count
FROM access_logs_live
GROUP BY category, action
ORDER BY event_count DESC;

-- Q3: Threat enrichment JOIN between live Parquet events and CVE reference catalog
SELECT l.category, r.severity, r.ref_cve, COUNT(*) AS hits
FROM access_logs_live l
JOIN threat_ref r ON l.category = r.category
GROUP BY l.category, r.severity, r.ref_cve
ORDER BY hits DESC;
