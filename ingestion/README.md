# Ingestion Layer: Event Generation & Kafka Producers

This directory contains the data generation utilities and Kafka producers responsible for simulating high-throughput network firewall and authentication logs.

## Components
- `gen_events.py`: Generates synthetic multi-attribute network logs conforming to standard enterprise security telemetry:
  - `timestamp`, `source_ip`, `source_port`, `destination_ip`, `protocol`, `status`, `action`, `date`
- `producer.py`: Publishes JSON-serialized logs to the Kafka topic `auth-events` partitioned by `source_ip`.
