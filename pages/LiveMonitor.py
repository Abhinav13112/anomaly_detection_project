import html
import time
import pandas as pd
import streamlit as st

from src.alert_system import AlertSystem
from src.database import get_setting, log_action
from src.realtime_monitor import RealTimeMonitor
from src.ui_shell import init_page, render_severity_badge

# 1. Shared Shell (Admin / Security Analyst)
init_page(
    title="Live Monitor",
    subtitle="Simulated multi-source log stream evaluated in real time through the Isolation Forest pipeline.",
    required_roles=["Admin", "Security Analyst"],
)

if "monitoring" not in st.session_state:
    st.session_state.monitoring = False
if "live_alerts" not in st.session_state:
    st.session_state.live_alerts = []
if "log_console_history" not in st.session_state:
    st.session_state.log_console_history = []

active_threshold = float(get_setting("detection_threshold", "0.08"))

# 2. Stream Controls
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Simulated Stream Configuration</div>", unsafe_allow_html=True)
    col_c1, col_c2, col_c3 = st.columns(3)
    with col_c1:
        log_source = st.selectbox(
            "Log Stream Source",
            options=["Apache Logs", "Nginx Logs", "Windows Event Logs", "Linux Syslogs"],
        )
    with col_c2:
        refresh_rate = st.slider("Interval (seconds)", min_value=0.5, max_value=4.0, value=1.0, step=0.5)
    with col_c3:
        anomaly_rate = st.slider("Simulated Anomaly Ratio (%)", min_value=1.0, max_value=30.0, value=10.0, step=1.0) / 100.0

    st.caption(f"Active threshold: {active_threshold:.2f} · Stream entries are simulated for demonstration.")

    col_btn_start, col_btn_clear = st.columns([3, 1])
    with col_btn_start:
        if st.session_state.monitoring:
            if st.button("Stop Stream", type="primary", use_container_width=True):
                st.session_state.monitoring = False
                log_action(st.session_state.username, "STOP_LIVE_MONITOR", f"Halted live monitoring stream for {log_source}.")
                st.rerun()
        else:
            if st.button("Start Stream", type="primary", use_container_width=True):
                st.session_state.monitoring = True
                log_action(st.session_state.username, "START_LIVE_MONITOR", f"Started live monitoring stream for {log_source}.")
                st.rerun()
    with col_btn_clear:
        if st.button("Clear Buffer", use_container_width=True):
            st.session_state.live_alerts = []
            st.session_state.log_console_history = []
            st.rerun()

# 3. Live Console & Flagged Alerts
col_term, col_active_alerts = st.columns([1.35, 1.0])

with col_term:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Simulated Log Stream</div>", unsafe_allow_html=True)
        rows_html = []
        for item in reversed(st.session_state.log_console_history):
            raw_esc = html.escape(item["raw_log"])
            if item.get("is_anomaly"):
                rows_html.append(f"<div class='ls-console-row flagged'>[FLAGGED] {raw_esc}</div>")
            else:
                rows_html.append(f"<div class='ls-console-row normal'>[NORMAL] {raw_esc}</div>")

        inner = "".join(rows_html) if rows_html else (
            "<div style='color:#64748B;'>Stream idle. Click <b>Start Stream</b> to evaluate simulated logs.</div>"
        )
        st.markdown(f"<div class='ls-console'>{inner}</div>", unsafe_allow_html=True)

with col_active_alerts:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Recent Flagged Stream Events</div>", unsafe_allow_html=True)
        if not st.session_state.live_alerts:
            st.info("No anomalies flagged in the active stream buffer.")
        else:
            for t in reversed(st.session_state.live_alerts[-5:]):
                sev_badge = render_severity_badge(t["severity"])
                st.markdown(
                    f"""
                    <div class="ls-subtle-box">
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                            <strong style="font-size:0.875rem; color:#111827;">{html.escape(t['threat_type'])}</strong>
                            {sev_badge}
                        </div>
                        <div style="font-size:0.78rem; color:#475569;">
                            Host: <code>{html.escape(t['ip_address'])}</code> · {html.escape(t['timestamp'])} · Signal: <b>{t['confidence']}%</b>
                        </div>
                        <div style="font-size:0.78rem; color:#111827; font-family:monospace; margin-top:4px;">{html.escape(t['message'])}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

# 4. Execution Tick
if st.session_state.monitoring:
    monitor = RealTimeMonitor()
    alerter = AlertSystem()

    entry = monitor.generate_raw_log_entry(log_type=log_source, anomaly_rate=anomaly_rate)
    is_anomaly, threat_details = monitor.process_and_evaluate(entry)

    st.session_state.log_console_history.append({"raw_log": entry["raw_log"], "is_anomaly": is_anomaly})
    if len(st.session_state.log_console_history) > 30:
        st.session_state.log_console_history.pop(0)

    if is_anomaly and threat_details:
        threat = threat_details[0]
        st.session_state.live_alerts.append(threat)
        alerter.generate_alerts(
            df=pd.DataFrame([entry]),
            anomalies=[True],
            analysis_id=None,
            save_to_db=True,
            detailed_threats=threat_details,
        )

    time.sleep(refresh_rate)
    st.rerun()
