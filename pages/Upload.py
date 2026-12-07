import os
import time
import pandas as pd
import streamlit as st

from src.alert_system import AlertSystem
from src.anomaly_detector import AnomalyDetector
from src.database import add_analysis_run, get_setting, log_action
from src.feature_extractor import FeatureExtractor
from src.incident_correlator import correlate_incidents
from src.log_parser import LogParseError
from src.pre import LogPreprocessor
from src.ui_shell import init_page

# 1. Shared Shell (Admin / Security Analyst)
init_page(
    title="Log Analysis",
    subtitle="Upload and validate log files, execute Isolation Forest inference, and inspect filtered detection results.",
    required_roles=["Admin", "Security Analyst"],
)

# 2. Compact Upload Section
with st.container(border=True):
    col_u1, col_u2 = st.columns([2.2, 1.3])
    with col_u1:
        st.markdown("<div class='ls-section-title'>Upload Log File</div>", unsafe_allow_html=True)
        uploaded_file = st.file_uploader(
            "Select a log file",
            type=["csv", "log", "txt", "json", "jsonl"],
            label_visibility="collapsed",
        )
    with col_u2:
        st.markdown("<div class='ls-section-title'>Supported Formats</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <div style="font-size:0.82rem; color:#475569; line-height:1.55;">
                • <b>Structured CSV</b> (<code>timestamp, ip_address, status_code, message</code>)<br>
                • <b>Apache / Nginx</b> Common &amp; Combined access logs (<code>.log</code>)<br>
                • <b>Linux Syslog</b> &amp; pipe-delimited events (<code>.log</code>, <code>.txt</code>)<br>
                • <b>JSON / JSONL</b> log streams (<code>.json</code>, <code>.jsonl</code>)
            </div>
            """,
            unsafe_allow_html=True,
        )

active_threshold = float(get_setting("detection_threshold", "0.08"))

if uploaded_file is not None:
    os.makedirs("uploads", exist_ok=True)
    safe_name = os.path.basename(uploaded_file.name)
    file_path = os.path.join("uploads", safe_name)
    with open(file_path, "wb") as f:
        f.write(uploaded_file.getbuffer())

    try:
        t_parse_start = time.perf_counter()
        preprocessor = LogPreprocessor(file_path)
        df_parsed = preprocessor.load_and_preprocess()
        parse_report = preprocessor.last_report

        with st.container(border=True):
            st.markdown("<div class='ls-section-title'>Validation & Log Preview</div>", unsafe_allow_html=True)

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Filename", safe_name)
            m2.metric("Detected Format", parse_report.detected_format)
            m3.metric("Valid Records", f"{parse_report.parsed_rows:,}")
            m4.metric("Skipped Lines", f"{parse_report.skipped_rows:,}")

            if parse_report.warnings:
                for warn in parse_report.warnings:
                    st.warning(warn)
            else:
                st.success(f"Validation passed ({uploaded_file.size / 1024:.1f} KB). Active sensitivity threshold: {active_threshold:.2f}.")

            st.dataframe(
                df_parsed[["timestamp", "ip_address", "status_code", "message"]].head(5),
                use_container_width=True,
                hide_index=True,
            )

            run_clicked = st.button("Run Analysis", type="primary", use_container_width=False)

        if run_clicked:
            with st.status("Running LogSentrix AI analysis pipeline...", expanded=True) as status_box:
                st.write("Loading feature extractors (TF-IDF + LSA + structural signals)...")
                extractor = FeatureExtractor()
                extractor.load()
                features = extractor.transform(df_parsed)

                st.write(f"Executing Isolation Forest inference (threshold={active_threshold:.2f})...")
                detector = AnomalyDetector()
                detector.load()
                anomalies = detector.detect(features, threshold=active_threshold)

                st.write("Extracting evidence signals and correlating incidents...")
                detailed_threats = detector.analyze_threats(
                    df_parsed,
                    anomalies,
                    features,
                    extractor=extractor,
                    threshold=active_threshold,
                )
                incidents = correlate_incidents(detailed_threats)

                elapsed_ms = (time.perf_counter() - t_parse_start) * 1000.0
                total_logs = len(df_parsed)
                anomalies_count = len(detailed_threats)
                mean_signal = (
                    round(sum(t["confidence"] for t in detailed_threats) / anomalies_count, 2)
                    if anomalies_count > 0
                    else 0.0
                )
                anom_rate = (anomalies_count / total_logs) if total_logs > 0 else 0.0
                risk_score = round(min(max(anom_rate * 300.0, 2.0), 99.0), 1) if anomalies_count > 0 else 2.0

                st.write("Persisting analysis run and dispatching alerts...")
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

                log_action(
                    st.session_state.username,
                    "RUN_ANALYSIS",
                    f"Processed '{safe_name}' ({parse_report.detected_format}, {total_logs} logs) -> {anomalies_count} anomalies, {len(incidents)} incidents in {elapsed_ms:.1f} ms.",
                )

                st.session_state["selected_analysis_id"] = analysis_id
                st.session_state["last_analysis_result"] = {
                    "analysis_id": analysis_id,
                    "filename": safe_name,
                    "total_logs": total_logs,
                    "anomalies_count": anomalies_count,
                    "incidents_count": len(incidents),
                    "mean_signal": mean_signal,
                    "risk_score": risk_score,
                    "elapsed_ms": elapsed_ms,
                    "threats": detailed_threats,
                    "incidents": incidents,
                }
                status_box.update(
                    label=f"Analysis complete (Run #{analysis_id} · {anomalies_count} anomalies in {elapsed_ms:.1f} ms)",
                    state="complete",
                    expanded=False,
                )

    except (LogParseError, FileNotFoundError) as exc:
        st.error(f"Validation failed: {exc}")
        log_action(
            st.session_state.username,
            "RUN_ANALYSIS_FAILED",
            f"Validation error on '{safe_name}': {str(exc)[:150]}",
        )
    except Exception as exc:
        st.error(f"Unexpected error processing log file: {exc}")
        log_action(
            st.session_state.username,
            "RUN_ANALYSIS_FAILED",
            f"Failed analysis run on '{safe_name}': {str(exc)[:150]}",
        )

# 3. Persistent Detection Results & Filters for Latest Run
last_res = st.session_state.get("last_analysis_result")
if last_res:
    with st.container(border=True):
        st.markdown(
            f"<div class='ls-section-title'>Detection Results — Run #{last_res['analysis_id']} ({last_res['filename']})</div>",
            unsafe_allow_html=True,
        )
        r1, r2, r3, r4, r5 = st.columns(5)
        r1.metric("Logs Processed", f"{last_res['total_logs']:,}")
        r2.metric("Anomalies Flagged", last_res["anomalies_count"])
        r3.metric("Correlated Incidents", last_res["incidents_count"])
        r4.metric("Mean Signal", f"{last_res['mean_signal']}%")
        r5.metric("Latency", f"{last_res['elapsed_ms']:.1f} ms")

        threats_list = last_res["threats"]
        if not threats_list:
            st.success("No anomalous records crossed the active sensitivity threshold in this batch.")
        else:
            df_res = pd.DataFrame(threats_list)
            f1, f2, f3 = st.columns(3)
            with f1:
                ip_filter = st.text_input("Filter by Source IP", placeholder="e.g. 203.0.113")
            with f2:
                sev_opts = sorted(df_res["severity"].unique().tolist())
                sev_filter = st.multiselect("Severity", options=sev_opts, default=sev_opts)
            with f3:
                cat_opts = sorted(df_res["threat_type"].unique().tolist())
                cat_filter = st.multiselect("Threat Category", options=cat_opts, default=cat_opts)

            filtered_res = df_res.copy()
            if ip_filter:
                filtered_res = filtered_res[filtered_res["ip_address"].astype(str).str.contains(ip_filter, case=False, na=False)]
            if sev_filter:
                filtered_res = filtered_res[filtered_res["severity"].isin(sev_filter)]
            if cat_filter:
                filtered_res = filtered_res[filtered_res["threat_type"].isin(cat_filter)]

            cols_show = [c for c in ["timestamp", "ip_address", "status_code", "threat_type", "severity", "confidence", "anomaly_score", "message"] if c in filtered_res.columns]
            st.dataframe(filtered_res[cols_show], use_container_width=True, hide_index=True)

        c_nav1, c_nav2, c_nav3 = st.columns(3)
        with c_nav1:
            if st.button("Open Threat Intelligence", use_container_width=True):
                st.switch_page("pages/Threats.py")
        with c_nav2:
            if st.button("Inspect Incidents", use_container_width=True):
                st.switch_page("pages/Incidents.py")
        with c_nav3:
            if st.button("Export Report", use_container_width=True):
                st.switch_page("pages/Reports.py")
