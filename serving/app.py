"""Streamlit Interactive SOC Dashboard (Layer 5: Visualization).

5-Tab Architecture:
1. Live SOC Monitor                — Real-time Kafka->Spark EPS, per-minute chart, active Brute-Force alerts
2. Live HBase IP Lookup (<10 ms)   — Sub-10ms point-lookup with salted Row Key & measured latency
3. Descriptive & Diagnostic        — Global KPIs, category/action trends, and Protocol Mitigation Funnel
4. Predictive & Prescriptive       — Random Forest vs Naive MAE comparison & IP /24 isolation policies
5. Architecture & System Health    — Live 5-layer health status, RAM/schema info, & on-demand Batch ETL trigger
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from storage.hbase_client import HBaseReputationClient, make_row_key

st.set_page_config(
    page_title="Real-Time IP Threat Intelligence | SOC Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_data(ttl=5)
def load_live_parquet(path_str: str) -> pd.DataFrame:
    p = Path(path_str)
    if not p.exists():
        return pd.DataFrame()
    try:
        return pd.read_parquet(p)
    except Exception:
        return pd.DataFrame()


@st.cache_data(ttl=5)
def load_json_file(path_str: str) -> Dict[str, Any]:
    p = Path(path_str)
    if not p.exists():
        return {}
    try:
        with p.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


@st.cache_data(ttl=60)
def load_batch_parquet(path_str: str) -> pd.DataFrame:
    p = Path(path_str)
    if not p.exists():
        return pd.DataFrame()
    try:
        return pd.read_parquet(p)
    except Exception:
        return pd.DataFrame()


def check_tcp_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_hbase_client() -> HBaseReputationClient:
    return HBaseReputationClient()


# =============================================================================
# SIDEBAR CONTROLS
# =============================================================================
st.sidebar.title("🛡️ SOC Control Panel")
st.sidebar.caption("Real-Time IP Threat Intelligence Platform (5-Layer Big Data)")

daily_agg_all = load_batch_parquet(str(config.DAILY_AGG_PATH))
selected_categories = st.sidebar.multiselect(
    "Filter Threat Categories",
    options=config.THREAT_CATEGORIES,
    default=config.THREAT_CATEGORIES,
)
selected_gateways = st.sidebar.multiselect(
    "Filter Network Gateways",
    options=config.GATEWAYS,
    default=config.GATEWAYS,
)

st.sidebar.divider()
auto_refresh = st.sidebar.checkbox("Auto-refresh live views (5s)", value=False)
if st.sidebar.button("🔄 Refresh All Caches"):
    st.cache_data.clear()
    st.rerun()

if st.sidebar.button("⚙️ Run Batch ETL Refresh"):
    with st.sidebar.status("Running Spark SQL Batch ETL...", expanded=True):
        proc = subprocess.run(
            [sys.executable, str(config.BASE_DIR / "processing" / "batch" / "batch_etl.py")],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if proc.returncode == 0:
            st.cache_data.clear()
            st.success("Batch ETL refreshed successfully.")
        else:
            st.error(f"Batch ETL failed:\n{proc.stderr[-600:]}")

st.sidebar.divider()
st.sidebar.markdown(
    "**Quick Service UIs**\n"
    f"- HBase Master: `http://localhost:{config.HBASE_MASTER_UI_PORT}`\n"
    f"- HiveServer2: `http://localhost:{config.HIVE_UI_PORT}`\n"
    f"- Kafka Topic: `{config.KAFKA_TOPIC}` (`{config.KAFKA_PARTITIONS}` partitions)"
)

# =============================================================================
# HEADER
# =============================================================================
st.title("🛡️ Real-Time IP Threat Intelligence & Network Security Analytics")
st.caption(
    "5-Layer Hybrid Big Data Pipeline: Apache Kafka KRaft → Spark Structured Streaming & Hive/Spark SQL "
    "→ Apache HBase + Parquet Data Lake → Serving Views → Streamlit SOC Dashboard"
)

tab1, tab2, tab3, tab4, tab5 = st.tabs(
    [
        "📡 Live SOC Monitor",
        "⚡ Live HBase IP Lookup (<10 ms)",
        "📊 Descriptive & Diagnostic",
        "🔮 Predictive & Prescriptive",
        "🏗️ Architecture & System Health",
    ]
)

# =============================================================================
# TAB 1: LIVE SOC MONITOR
# =============================================================================
with tab1:
    st.subheader("Real-Time Stream Processing Monitor (Kafka → Spark Structured Streaming)")
    live_metrics = load_json_file(str(config.LIVE_METRICS_PATH))
    live_min_df = load_live_parquet(str(config.LIVE_PER_MINUTE_PATH))
    live_alerts_df = load_live_parquet(str(config.LIVE_ALERTS_PATH))

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Streaming Batches", f"{live_metrics.get('batches_processed', 0):,}")
    c2.metric("Windowed Events", f"{live_metrics.get('total_events_observed', 0):,}")
    c3.metric("Active Brute-Force Alerts", f"{len(live_alerts_df):,}")
    c4.metric("HBase Upsert Backend", str(live_metrics.get("hbase_backend", "pending")).upper())

    if live_metrics.get("last_updated"):
        st.caption(f"Last streaming update (UTC): `{live_metrics['last_updated']}`")

    if not live_min_df.empty:
        filtered_live = live_min_df[live_min_df["category"].isin(selected_categories)]
        fig_live = px.line(
            filtered_live,
            x="window_start",
            y="event_count",
            color="category",
            markers=True,
            title="Live 1-Minute Window Event Volume by Category",
            labels={"window_start": "Window Start (UTC)", "event_count": "Events / Minute"},
        )
        fig_live.update_layout(height=360, legend_title_text="Category")
        st.plotly_chart(fig_live, use_container_width=True)
    else:
        st.info("Waiting for Spark Structured Streaming batches (`data/serving/live_per_minute.parquet`).")

    st.markdown("#### 🚨 Active Brute-Force Alerts (>20 Attempts/Min → Auto-Blocked in HBase)")
    if not live_alerts_df.empty:
        st.dataframe(live_alerts_df, use_container_width=True, hide_index=True)
    else:
        st.success(
            f"No active Brute-Force alerts yet. Run `./scripts/demo_attack.sh {config.DEMO_TARGET_IP}` "
            "to trigger live escalation."
        )

# =============================================================================
# TAB 2: LIVE HBASE IP LOOKUP (< 10 ms)
# =============================================================================
with tab2:
    st.subheader("Sub-10ms Wide-Column Point Lookup (Apache HBase `ip_reputation`)")

    q1, q2, q3, q4 = st.columns([3, 1, 1, 1])
    if "lookup_ip" not in st.session_state:
        st.session_state["lookup_ip"] = config.DEMO_TARGET_IP

    if q2.button(f"Demo IP ({config.DEMO_TARGET_IP})"):
        st.session_state["lookup_ip"] = config.DEMO_TARGET_IP
    if q3.button("Tor Attacker (185.220.101.5)"):
        st.session_state["lookup_ip"] = "185.220.101.5"
    if q4.button("DDoS Host (45.155.205.233)"):
        st.session_state["lookup_ip"] = "45.155.205.233"

    ip_input = q1.text_input("Enter IPv4 Address to Query HBase", value=st.session_state["lookup_ip"])
    st.session_state["lookup_ip"] = ip_input.strip()

    if ip_input.strip():
        rk = make_row_key(ip_input.strip())
        client = get_hbase_client()
        try:
            rec, latency_ms, backend = client.get_ip(ip_input.strip())
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Computed Anti-Hotspot Row Key", rk)
            m2.metric("Actual Query Latency", f"{latency_ms:.2f} ms", delta="PASS (<10 ms)" if latency_ms < 10 else "ABOVE 10 ms")
            m3.metric("Driver Backend", backend.upper())
            if rec:
                action = rec["threat"].get("last_action", "UNKNOWN")
                score = rec["threat"].get("risk_score", "0")
                m4.metric("Reputation Status", f"{action} (Score {score})")

                col_info, col_threat = st.columns(2)
                with col_info:
                    st.markdown("**Column Family: `info` (Static Metadata)**")
                    st.json(rec["info"])
                with col_threat:
                    st.markdown("**Column Family: `threat` (Real-Time Risk State)**")
                    st.json(rec["threat"])
            else:
                m4.metric("Reputation Status", "CLEAN / UNREGISTERED")
                st.info(
                    f"IP `{ip_input.strip()}` is not currently listed in HBase `{config.HBASE_TABLE}`. "
                    f"Launch `./scripts/demo_attack.sh {ip_input.strip()}` to observe real-time blocking."
                )
        except Exception as exc:
            st.error(f"HBase lookup failed: {exc}")
        finally:
            client.close()

    st.divider()
    st.markdown("#### 🔥 Top-15 Highest-Risk IPs Scanned Directly from HBase")
    client = get_hbase_client()
    try:
        top_rows, scan_backend = client.scan_top_risks(limit=15)
        if top_rows:
            flat_rows = [
                {
                    "Row Key": r["row_key"],
                    "Source IP": r["src_ip"],
                    "Risk Score": int(r["threat"].get("risk_score", 0)),
                    "Last Action": r["threat"].get("last_action", ""),
                    "Category": r["threat"].get("category", ""),
                    "Attempts (1m)": r["threat"].get("attempts_1m", ""),
                    "Country": r["info"].get("country", ""),
                    "Entity Type": r["info"].get("entity_type", ""),
                    "Subnet /24": r["info"].get("subnet", ""),
                    "Updated At": r["threat"].get("updated_at", ""),
                }
                for r in top_rows
            ]
            st.dataframe(pd.DataFrame(flat_rows), use_container_width=True, hide_index=True)
            st.caption(f"Scanned via `{scan_backend.upper()}`.")
        else:
            st.warning("HBase table is empty. Run `python storage/init_hbase.py` to seed initial profiles.")
    except Exception as exc:
        st.error(f"Unable to scan HBase table: {exc}")
    finally:
        client.close()

# =============================================================================
# TAB 3: DESCRIPTIVE & DIAGNOSTIC ANALYTICS
# =============================================================================
with tab3:
    st.subheader("Level 1 (Descriptive) & Level 2 (Diagnostic) Analytics")
    funnel_df = load_batch_parquet(str(config.PROTOCOL_FUNNEL_PATH))

    if not daily_agg_all.empty:
        filt = daily_agg_all[
            daily_agg_all["category"].isin(selected_categories)
            & daily_agg_all["gateway"].isin(selected_gateways)
        ]
        total_ev = int(filt["event_count"].sum())
        blocked_ev = int(filt.loc[filt["action"] == "BLOCKED", "event_count"].sum())
        bf_df = filt[filt["category"] == "Brute-Force"]
        bf_total = int(bf_df["event_count"].sum())
        bf_blocked_pct = (
            100.0 * bf_df.loc[bf_df["action"] == "BLOCKED", "event_count"].sum() / bf_total
            if bf_total > 0
            else 0.0
        )

        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Total Historical + Live Events", f"{total_ev:,}")
        k2.metric("Blocked Events", f"{blocked_ev:,}", f"{(100.0 * blocked_ev / max(1, total_ev)):.1f}%")
        k3.metric("Brute-Force Events", f"{bf_total:,}")
        k4.metric("Brute-Force Block Rate", f"{bf_blocked_pct:.1f}%")

        col_a, col_b = st.columns(2)
        with col_a:
            cat_summary = filt.groupby(["category", "action"], as_index=False)["event_count"].sum()
            fig_cat = px.bar(
                cat_summary,
                x="category",
                y="event_count",
                color="action",
                barmode="stack",
                title="Event Distribution by Threat Category & Action",
                labels={"event_count": "Events", "category": "Category"},
            )
            st.plotly_chart(fig_cat, use_container_width=True)

        with col_b:
            daily_trend = filt.groupby(["event_date", "category"], as_index=False)["event_count"].sum()
            fig_trend = px.area(
                daily_trend,
                x="event_date",
                y="event_count",
                color="category",
                title="90-Day Daily Security Event Volume Trend",
                labels={"event_date": "Date", "event_count": "Events / Day"},
            )
            st.plotly_chart(fig_trend, use_container_width=True)
    else:
        st.warning("No batch aggregation found. Run `python processing/batch/batch_etl.py`.")

    st.divider()
    st.markdown("#### 🔍 Diagnostic Analysis: Protocol Mitigation Conversion Funnel")
    if not funnel_df.empty:
        c_left, c_right = st.columns([2, 1])
        with c_left:
            fig_funnel = px.bar(
                funnel_df,
                x="protocol",
                y="challenge_to_block_pct",
                color="challenge_to_block_pct",
                color_continuous_scale="RdYlGn",
                text="challenge_to_block_pct",
                title="Challenge → Block Conversion Rate by Protocol (%)",
                labels={"protocol": "Protocol", "challenge_to_block_pct": "Challenge → Block (%)"},
            )
            fig_funnel.update_traces(texttemplate="%{text:.1f}%", textposition="outside")
            fig_funnel.update_layout(yaxis_range=[0, 105])
            st.plotly_chart(fig_funnel, use_container_width=True)
        with c_right:
            st.dataframe(funnel_df, use_container_width=True, hide_index=True)
            udp_row = funnel_df[funnel_df["protocol"] == "udp"]
            if not udp_row.empty:
                udp_rate = float(udp_row["challenge_to_block_pct"].iloc[0])
                st.warning(
                    f"**Diagnostic Finding**: UDP exhibits the lowest mitigation conversion rate "
                    f"(`{udp_rate:.1f}%`), indicating stateless UDP spoofing/floods bypass standard "
                    "challenge handshakes and require rate-limiting / sinkhole policies."
                )

# =============================================================================
# TAB 4: PREDICTIVE & PRESCRIPTIVE ANALYTICS
# =============================================================================
with tab4:
    st.subheader("Level 3 (Predictive) & Level 4 (Prescriptive) Analytics")
    forecast_df = load_batch_parquet(str(config.DAILY_FORECAST_PATH))
    forecast_summary = load_json_file(str(config.FORECAST_SUMMARY_PATH))
    ip_rec_df = load_batch_parquet(str(config.IP_RECOMMENDATIONS_PATH))
    subnet_rec_df = load_batch_parquet(str(config.SUBNET_RECOMMENDATIONS_PATH))

    if forecast_summary and not forecast_df.empty:
        p1, p2, p3, p4 = st.columns(4)
        p1.metric("Naive Baseline MAE", f"{forecast_summary['naive_mae']:,.1f}")
        p2.metric("Random Forest MAE", f"{forecast_summary['rf_mae']:,.1f}")
        p3.metric("Selected Model", forecast_summary["selected_model"])
        p4.metric(
            f"Forecast ({forecast_summary['next_date']})",
            f"{forecast_summary['next_day_forecast']:,} events",
        )

        fig_fc = go.Figure()
        fig_fc.add_trace(
            go.Scatter(
                x=forecast_df["event_date"],
                y=forecast_df["actual_events"],
                mode="lines+markers",
                name="Actual Events",
                line=dict(width=3),
            )
        )
        fig_fc.add_trace(
            go.Scatter(
                x=forecast_df["event_date"],
                y=forecast_df["naive_pred"],
                mode="lines+markers",
                name=f"Naive Lag-1 (MAE {forecast_summary['naive_mae']:.1f})",
                line=dict(dash="dash"),
            )
        )
        fig_fc.add_trace(
            go.Scatter(
                x=forecast_df["event_date"],
                y=forecast_df["rf_pred"],
                mode="lines+markers",
                name=f"Random Forest (MAE {forecast_summary['rf_mae']:.1f})",
                line=dict(dash="dot"),
            )
        )
        fig_fc.update_layout(
            title=f"{forecast_summary['holdout_days']}-Day Holdout Model Evaluation (Transparent Model Selection)",
            xaxis_title="Date",
            yaxis_title="Daily Events",
            height=360,
        )
        st.plotly_chart(fig_fc, use_container_width=True)
        st.info(
            "Tree-based models (Random Forest) cannot extrapolate monotonically rising trends beyond their "
            "training range; automated MAE selection transparently picks the lower-error baseline."
        )

    st.divider()
    st.markdown("#### 🛡️ Prescriptive Security Policies (IP & `/24` Subnet Isolation)")
    col_sub, col_pol = st.columns([1, 1])

    with col_sub:
        st.markdown("**Recommended `/24` Subnet Isolations (`>=3` IPs with Risk Score `>=85`)**")
        if not subnet_rec_df.empty:
            st.dataframe(subnet_rec_df, use_container_width=True, hide_index=True)
        else:
            st.info("No /24 subnets currently exceed the isolation threshold.")

    with col_pol:
        st.markdown("**IP Policy Distribution (`BLOCK` / `CHALLENGE` / `MONITOR`)**")
        if not ip_rec_df.empty:
            pol_counts = ip_rec_df["recommended_policy"].value_counts().reset_index()
            pol_counts.columns = ["Policy", "IP Count"]
            fig_pol = px.pie(pol_counts, names="Policy", values="IP Count", hole=0.45)
            fig_pol.update_layout(height=280)
            st.plotly_chart(fig_pol, use_container_width=True)

    if not ip_rec_df.empty:
        st.markdown("**Top-25 Actionable IP Recommendations**")
        st.dataframe(ip_rec_df.head(25), use_container_width=True, hide_index=True)

# =============================================================================
# TAB 5: ARCHITECTURE & SYSTEM HEALTH
# =============================================================================
with tab5:
    st.subheader("5-Layer Platform Health & Operational Summary")

    kafka_ok = check_tcp_port("localhost", 9092)
    hbase_client = get_hbase_client()
    hbase_ok, hbase_backend, hbase_ms = hbase_client.ping()
    hbase_client.close()
    hive_ok = check_tcp_port(config.HIVE_HOST, config.HIVE_PORT)
    spark_live_ok = config.LIVE_METRICS_PATH.exists()
    serving_ok = config.DAILY_AGG_PATH.exists() and config.PROTOCOL_FUNNEL_PATH.exists()

    health_rows = [
        ("Layer 1 — Ingestion", "Apache Kafka 4.3.1 (KRaft)", "localhost:9092", "ONLINE" if kafka_ok else "OFFLINE", f"Topic `{config.KAFKA_TOPIC}` ({config.KAFKA_PARTITIONS} partitions)"),
        ("Layer 2 — Stream Processing", "Spark Structured Streaming 4.2.0", "Native .venv", "ONLINE" if spark_live_ok else "WAITING", "1m window, 2m watermark, >20 BF/m"),
        ("Layer 2 — Batch OLAP", "Apache Hive 4.2.1 (Tez)", f"{config.HIVE_HOST}:{config.HIVE_PORT}", "ONLINE" if hive_ok else "OFFLINE", "External Parquet tables on /data/lake"),
        ("Layer 3 — Fast Storage", "Apache HBase 2.6.7", f"{config.HBASE_HOST}:{config.HBASE_THRIFT_PORT}/{config.HBASE_REST_PORT}", "ONLINE" if hbase_ok else "OFFLINE", f"Backend={hbase_backend.upper()}, ping={hbase_ms:.2f} ms"),
        ("Layer 4 — Serving Views", "Pre-computed Parquet & JSON", "data/serving/", "READY" if serving_ok else "EMPTY", "Sub-second dashboard reads via @st.cache_data"),
    ]
    st.dataframe(
        pd.DataFrame(health_rows, columns=["Layer", "Component", "Endpoint", "Status", "Details"]),
        use_container_width=True,
        hide_index=True,
    )

    st.markdown(
        """
        **Optimizations Applied**:
        - **Kafka Partitioning**: Hash key `src_ip` guarantees per-IP ordering across 3 partitions.
        - **Spark Tuning**: `spark.sql.shuffle.partitions=3`, `spark.driver.memory=1536m`, checkpointed `append` Data Lake + 5s `foreachBatch` live HBase upsert.
        - **Columnar Data Lake**: Snappy-compressed Parquet partitioned by `event_date` (shared directly with HiveServer2).
        - **Anti-Hotspot HBase Row Key**: Deterministic `MD5(IP)[:3]#IP` with Thrift primary & REST auto-fallback.
        """
    )

if auto_refresh:
    time.sleep(5)
    st.rerun()
