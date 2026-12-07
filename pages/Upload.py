import os
import time
import pandas as pd
import streamlit as st

from src.alert_system import AlertSystem
from src.anomaly_detector import AnomalyDetector
from src.authentication import (
    enforce_permission,
    init_auth_state,
    load_custom_css,
    render_sidebar,
)
from src.database import add_analysis_run, get_setting, log_action
from src.feature_extractor import FeatureExtractor
from src.incident_correlator import correlate_incidents
from src.log_parser import LogParseError
from src.pre import LogPreprocessor

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

enforce_permission(["Admin", "Security Analyst"])

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>📂 INGEST LOG DATA</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Upload CSV, Apache/Nginx, Syslog, JSON/JSONL, or plaintext logs for AI anomaly intelligence.</p>",
    unsafe_allow_html=True,
)

# 4. Uploader Card
st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
uploaded_file = st.file_uploader(
    "Drag & drop system log file",
    type=["csv", "log", "txt", "json", "jsonl"],
    help="Supports CSV (timestamp, ip_address, status_code, message), Apache/Nginx access logs, Linux syslogs, pipe-delimited logs, and JSON/JSONL.",
)
st.markdown("</div>", unsafe_allow_html=True)

if uploaded_file is not None:
    os.makedirs("uploads", exist_ok=True)
    safe_name = os.path.basename(uploaded_file.name)
    file_path = os.path.join("uploads", safe_name)
    with open(file_path, "wb") as f:
        f.write(uploaded_file.getbuffer())

    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("📄 File Validation & Ingestion Summary")

    try:
        t_parse_start = time.perf_counter()
        preprocessor = LogPreprocessor(file_path)
        df_parsed = preprocessor.load_and_preprocess()
        parse_report = preprocessor.last_report

        col_meta_1, col_meta_2 = st.columns(2)
        with col_meta_1:
            st.write(f"**Filename:** `{safe_name}`")
            st.write(f"**Size:** `{uploaded_file.size / 1024:.2f} KB`")
            st.write(f"**Detected Format:** `{parse_report.detected_format}`")
        with col_meta_2:
            st.success("✅ Valid Log Input Normalized")
            st.write(
                f"**Records:** `{parse_report.parsed_rows}` valid / "
                f"`{parse_report.total_lines}` total lines (`{parse_report.skipped_rows}` skipped)"
            )

        if parse_report.warnings:
            for warn in parse_report.warnings:
                st.warning(f"⚠️ {warn}")

        st.write("**Normalized Preview (Top 5 rows):**")
        st.dataframe(
            df_parsed[["timestamp", "ip_address", "status_code", "message"]].head(5),
            use_container_width=True,
            hide_index=True,
        )

        active_threshold = float(get_setting("detection_threshold", "0.08"))
        st.caption(f"Active Isolation Forest sensitivity threshold: `{active_threshold:.2f}` (configurable in Settings).")
        analyze_btn = st.button("🚀 Run AI Analysis Pipeline", use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

        if analyze_btn:
            st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
            st.subheader("⚙️ AI Processing Pipeline")

            pipeline_steps = [
                "Log Normalization & Validation",
                "Feature Engineering (LSA + Status + Structure)",
                "Isolation Forest Inference",
                "Evidence Extraction & Incident Correlation",
                "Database Persistence & Alert Dispatch",
            ]
            progress_bar = st.progress(0)
            status_text = st.empty()
            step_placeholders = [st.empty() for _ in pipeline_steps]

            def render_steps(active_idx: int):
                progress_bar.progress(int(((active_idx + 1) / len(pipeline_steps)) * 100))
                status_text.write(f"**Current Phase:** *{pipeline_steps[active_idx]}...*")
                for idx, name in enumerate(pipeline_steps):
                    if idx < active_idx:
                        step_placeholders[idx].markdown(
                            f"<div class='pipeline-step complete'>✅ {name}</div>", unsafe_allow_html=True
                        )
                    elif idx == active_idx:
                        step_placeholders[idx].markdown(
                            f"<div class='pipeline-step active'>⚡ {name}</div>", unsafe_allow_html=True
                        )
                    else:
                        step_placeholders[idx].markdown(
                            f"<div class='pipeline-step'>{name}</div>", unsafe_allow_html=True
                        )

            # Step 1: Normalized DF already validated
            t_start = t_parse_start
            render_steps(0)

            # Step 2: Feature Extraction
            render_steps(1)
            extractor = FeatureExtractor()
            extractor.load()
            features = extractor.transform(df_parsed)

            # Step 3: Anomaly Detection
            render_steps(2)
            detector = AnomalyDetector()
            detector.load()
            anomalies = detector.detect(features, threshold=active_threshold)

            # Step 4: Evidence & Incident Correlation
            render_steps(3)
            detailed_threats = detector.analyze_threats(
                df_parsed,
                anomalies,
                features,
                extractor=extractor,
                threshold=active_threshold,
            )
            incidents = correlate_incidents(detailed_threats)

            # Step 5: Persistence & Alerts
            render_steps(4)
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0
            total_logs = len(df_parsed)
            anomalies_count = len(detailed_threats)
            mean_signal = (
                round(sum(t["confidence"] for t in detailed_threats) / anomalies_count, 2)
                if anomalies_count > 0
                else 0.0
            )
            anom_rate = (anomalies_count / total_logs) if total_logs > 0 else 0.0
            risk_score = round(min(max(anom_rate * 300.0, 2.0), 99.0), 1) if anomalies_count > 0 else 2.0

            analysis_id = add_analysis_run(
                filename=safe_name,
                total_logs=total_logs,
                anomalies_count=anomalies_count,
                accuracy=mean_signal,
                risk_score=risk_score,
                processing_ms=elapsed_ms,
                source_format=parse_report.detected_format,
                skipped_rows=parse_report.skipped_rows,
            )

            alerter = AlertSystem()
            if anomalies_count > 0:
                alerter.generate_alerts(
                    df_parsed,
                    anomalies,
                    analysis_id=analysis_id,
                    save_to_db=True,
                    detailed_threats=detailed_threats,
                )

            for idx, name in enumerate(pipeline_steps):
                step_placeholders[idx].markdown(
                    f"<div class='pipeline-step complete'>✅ {name}</div>", unsafe_allow_html=True
                )

            log_action(
                st.session_state.username,
                "RUN_ANALYSIS",
                f"Processed '{safe_name}' ({parse_report.detected_format}, {total_logs} logs) -> {anomalies_count} anomalies, {len(incidents)} incidents in {elapsed_ms:.1f} ms.",
            )
            st.session_state["selected_analysis_id"] = analysis_id
            status_text.success(f"🎉 Processing Pipeline Completed in {elapsed_ms:.1f} ms (Run #{analysis_id})")
            st.markdown("</div>", unsafe_allow_html=True)

            # Summary Metrics Card
            st.markdown(
                f"""
                <div class="cyber-card">
                    <h3 style="color:#4f46e5; margin-bottom: 10px;">📊 Batch Analysis Summary (Run #{analysis_id})</h3>
                    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; color:#111827;">
                        <div>Logs Processed: <b>{total_logs:,}</b></div>
                        <div>Anomalies Flagged: <b style="color:#dc2626;">{anomalies_count}</b> ({anom_rate*100:.1f}%)</div>
                        <div>Correlated Incidents: <b style="color:#4f46e5;">{len(incidents)}</b></div>
                        <div>Mean Signal Strength: <b style="color:#059669;">{mean_signal}%</b></div>
                        <div>Batch Risk Index: <b>{risk_score} / 100</b></div>
                        <div>Processing Time: <b>{elapsed_ms:.1f} ms</b></div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            if incidents:
                st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
                st.subheader("🧩 Top Correlated Incidents Detected")
                for inc in incidents[:5]:
                    st.markdown(
                        f"- **{inc['incident_id']} [{inc['severity']}] {inc['title']}** — "
                        f"*{inc['correlation_reason']}* (`{inc['start_time']}` → `{inc['end_time']}`)"
                    )
                st.markdown("</div>", unsafe_allow_html=True)
            else:
                st.info("🟢 No anomalous log patterns crossed the active sensitivity threshold in this batch.")

            col_actions = st.columns(3)
            with col_actions[0]:
                if st.button("🚨 Investigate Threats & Incidents", use_container_width=True):
                    st.switch_page("pages/Threats.py")
            with col_actions[1]:
                if st.button("📊 View Analytics Dashboard", use_container_width=True):
                    st.switch_page("pages/Analytics.py")
            with col_actions[2]:
                if st.button("📥 Export Batch Report", use_container_width=True):
                    st.switch_page("pages/Reports.py")

    except (LogParseError, FileNotFoundError) as exc:
        st.error(f"❌ Log Validation Error: {exc}")
        st.markdown("</div>", unsafe_allow_html=True)
        log_action(
            st.session_state.username,
            "RUN_ANALYSIS_FAILED",
            f"Validation error on '{safe_name}': {str(exc)[:150]}",
        )
    except Exception as exc:
        st.error(f"❌ Unexpected error processing log file: {exc}")
        st.markdown("</div>", unsafe_allow_html=True)
        log_action(
            st.session_state.username,
            "RUN_ANALYSIS_FAILED",
            f"Failed analysis run on '{safe_name}'. Details: {str(exc)[:150]}",
        )
