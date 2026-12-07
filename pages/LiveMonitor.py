import html
import time
import pandas as pd
import streamlit as st

from src.alert_system import AlertSystem
from src.authentication import (
    enforce_permission,
    init_auth_state,
    load_custom_css,
    render_sidebar,
)
from src.database import get_setting, log_action
from src.realtime_monitor import RealTimeMonitor

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

enforce_permission(["Admin", "Security Analyst"])

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

if "monitoring" not in st.session_state:
    st.session_state.monitoring = False
if "live_alerts" not in st.session_state:
    st.session_state.live_alerts = []
if "log_console_history" not in st.session_state:
    st.session_state.log_console_history = []

# 3. Header
st.markdown("<h1 class='cyber-title'>🔥 LIVE STREAM SIMULATOR</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Simulated multi-source log stream evaluated in real time through the trained Isolation Forest pipeline.</p>",
    unsafe_allow_html=True,
)

# 4. Configuration Card
st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
st.subheader("⚙️ Simulated Feed Configuration")

col_c1, col_c2, col_c3 = st.columns(3)
with col_c1:
    log_source = st.selectbox(
        "Select Log Stream Source:",
        options=["Apache Logs", "Nginx Logs", "Windows Event Logs", "Linux Syslogs"],
    )
with col_c2:
    refresh_rate = st.slider("Ingestion Interval (s)", min_value=0.5, max_value=4.0, value=1.0, step=0.5)
with col_c3:
    anomaly_rate = st.slider("Simulated Anomaly Ratio (%)", min_value=1.0, max_value=30.0, value=10.0, step=1.0) / 100.0

active_threshold = float(get_setting("detection_threshold", "0.08"))
st.caption(f"Active Isolation Forest sensitivity threshold: `{active_threshold:.2f}` | Note: Log stream is simulated for demonstration.")

col_btn_start, col_btn_clear = st.columns([3, 1])
with col_btn_start:
    if st.session_state.monitoring:
        if st.button("🔴 HALT FEED MONITORING", use_container_width=True):
            st.session_state.monitoring = False
            log_action(st.session_state.username, "STOP_LIVE_MONITOR", f"Halted live monitoring stream for {log_source}.")
            st.rerun()
    else:
        if st.button("🟢 INITIATE LIVE MONITORING", use_container_width=True):
            st.session_state.monitoring = True
            log_action(st.session_state.username, "START_LIVE_MONITOR", f"Started live monitoring stream for {log_source}.")
            st.rerun()

with col_btn_clear:
    if st.button("🧹 Clear Streams", use_container_width=True):
        st.session_state.live_alerts = []
        st.session_state.log_console_history = []
        st.success("Buffer cleared.")
        time.sleep(0.3)
        st.rerun()

st.markdown("</div>", unsafe_allow_html=True)

# 5. Live Terminal & Active Alerts
col_term, col_active_alerts = st.columns([5, 4])

with col_term:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("📟 Simulated Endpoint Log Stream")

    console_lines = []
    for item in reversed(st.session_state.log_console_history):
        raw_esc = html.escape(item["raw_log"])
        if item.get("is_anomaly"):
            console_lines.append(
                f"<div style='border-left:3px solid #dc2626; padding:3px 8px; margin-bottom:5px; "
                f"background:rgba(239,68,68,0.08); font-family:monospace; font-size:0.84rem; font-weight:bold;'>"
                f"[FLAGGED] {raw_esc}</div>"
            )
        else:
            console_lines.append(
                f"<div style='border-left:3px solid #10b981; padding:3px 8px; margin-bottom:5px; "
                f"font-family:monospace; font-size:0.84rem;'>"
                f"[NORMAL] {raw_esc}</div>"
            )

    console_html = "".join(console_lines) if console_lines else (
        "<div style='font-family:monospace; font-size:0.85rem;'>"
        "Stream idle. Click 'INITIATE LIVE MONITORING' to start simulated log evaluation..."
        "</div>"
    )
    st.markdown(
        f"<div class='cyber-console' style='height: 380px; overflow-y: auto;'>{console_html}</div>",
        unsafe_allow_html=True,
    )
    st.markdown("</div>", unsafe_allow_html=True)

with col_active_alerts:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🚨 Live Anomaly Ticker")

    if not st.session_state.live_alerts:
        st.info("No anomalies flagged in the active stream buffer.")
    else:
        for t in reversed(st.session_state.live_alerts[-5:]):
            sev = t["severity"]
            sev_hex = {"Critical": "#b91c1c", "High": "#c2410c", "Medium": "#854d0e", "Low": "#1d4ed8"}.get(sev, "#374151")
            st.markdown(
                f"""
                <div style="background:rgba(239, 68, 68, 0.06); border-left: 4px solid {sev_hex}; border-radius: 4px; padding: 10px; margin-bottom: 10px;">
                    <div style="font-weight: bold; color: #111827;">{html.escape(t['threat_type'])} <span style="color:{sev_hex}; font-size:0.8rem;">[{sev}]</span></div>
                    <div style="font-size: 0.8rem; color: #4b5563;">Host: <code>{html.escape(t['ip_address'])}</code> | Time: {html.escape(t['timestamp'])} | Signal: <b>{t['confidence']}%</b></div>
                    <div style="font-size: 0.8rem; color: #1f2937; font-family: monospace; margin-top:4px;">{html.escape(t['message'])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("</div>", unsafe_allow_html=True)

# 6. Loop step when active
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
