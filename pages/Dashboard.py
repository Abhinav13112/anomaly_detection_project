from datetime import datetime
import streamlit as st

from src.authentication import init_auth_state, load_custom_css, render_sidebar
from src.database import get_analyses_history, get_audit_logs, get_kpis, get_threats
from src.incident_correlator import correlate_incidents

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header with Console Clock
col_title, col_clock = st.columns([3, 1])
with col_title:
    st.markdown("<h1 class='cyber-title'>🏠 SECURITY OVERVIEW DASHBOARD</h1>", unsafe_allow_html=True)
with col_clock:
    now = datetime.now()
    st.markdown(
        f"""
        <div class="cyber-card" style="padding: 8px 15px; text-align: center; border-left: 4px solid #6366f1; margin-bottom: 0;">
            <div style="font-size: 0.75rem; color: #4b5563; text-transform: uppercase;">Console Time</div>
            <div style="font-family: 'Share Tech Mono'; font-size: 1.05rem; color: #111827; font-weight: bold;">
                {now.strftime("%Y-%m-%d %H:%M:%S")}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# 4. Fetch Real Metrics from SQLite
kpis = get_kpis()
total_logs = kpis["total_logs"]
anomalies_count = kpis["total_anomalies"]
open_anomalies = kpis["open_threats"]
mean_signal = kpis["avg_confidence"]
avg_latency_ms = kpis["avg_processing_ms"]

risk_score = kpis["avg_risk"] if total_logs > 0 else (min(round(open_anomalies * 2.5, 1), 95.0) if open_anomalies > 0 else 0.0)
system_health = (
    "Optimal (No Open Alerts)"
    if open_anomalies == 0
    else ("Warning (Review Queue)" if open_anomalies < 10 else "Elevated Risk (Open Alerts)")
)

# 5. KPI Cards
st.markdown(
    f"""
    <div class="metric-container">
        <div class="kpi-card">
            <div class="kpi-label">Batch Logs Analyzed</div>
            <div class="kpi-value">{total_logs:,}</div>
        </div>
        <div class="kpi-card anomaly">
            <div class="kpi-label">Anomalies Flagged</div>
            <div class="kpi-value">{anomalies_count}</div>
        </div>
        <div class="kpi-card accuracy">
            <div class="kpi-label">Mean Signal Strength</div>
            <div class="kpi-value">{mean_signal}%</div>
        </div>
        <div class="kpi-card health">
            <div class="kpi-label">Mean Batch Risk Index</div>
            <div class="kpi-value">{risk_score}/100</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# 6. Status Banner
threats = get_threats(limit=100)
threat_dicts = [dict(t) for t in threats]
incidents = correlate_incidents(threat_dicts)
critical_open = sum(1 for t in threat_dicts if t.get("status") == "Open" and t.get("severity") == "Critical")

if open_anomalies > 0:
    level_txt = "CRITICAL" if critical_open > 0 else "ELEVATED"
    st.markdown(
        f"""
        <div class="alert-banner alert-critical">
            <div>
                <strong>🚨 ACTIVE ALERTS:</strong> {open_anomalies} unresolved anomaly alert(s) across {len(incidents)} correlated incident(s) ({critical_open} Critical).
            </div>
            <div style="font-family: 'Share Tech Mono'; background: rgba(185,28,28,0.12); color:#b91c1c; padding: 3px 10px; border-radius: 4px; font-weight:bold;">
                RISK LEVEL: {level_txt}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
else:
    st.markdown(
        """
        <div class="alert-banner" style="background: rgba(16, 185, 129, 0.12); border-color: #10b981; color: #065f46;">
            <div>
                <strong>🟢 ENVIRONMENT CLEAR:</strong> No unresolved anomalies currently open in the investigation queue.
            </div>
            <div style="font-family: 'Share Tech Mono'; background: rgba(16,185,129,0.2); padding: 3px 10px; border-radius: 4px; color: #065f46; font-weight:bold;">
                RISK LEVEL: MINIMAL
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# 7. Split Columns: Recent Threats + System Status & Audit Logs
col_alerts, col_system = st.columns([2, 1])

with col_alerts:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🚨 Recent Flagged Anomalies")

    if not threats:
        st.info("No threat entries found. Upload a log file on the Upload page to run analysis.")
    else:
        for t in threats[:5]:
            sev = t["severity"]
            badge_styles = {
                "Critical": "background:rgba(239,68,68,0.12); border:1px solid #ef4444; color:#b91c1c;",
                "High": "background:rgba(249,115,22,0.12); border:1px solid #f97316; color:#c2410c;",
                "Medium": "background:rgba(234,179,8,0.15); border:1px solid #eab308; color:#854d0e;",
                "Low": "background:rgba(59,130,246,0.12); border:1px solid #3b82f6; color:#1d4ed8;",
            }
            sev_style = badge_styles.get(sev, badge_styles["Medium"])
            sev_badge = f"<span style='{sev_style} padding: 2px 6px; border-radius: 4px; font-size:0.75rem; font-weight:bold;'>{sev}</span>"
            status_badge = f"<span style='float:right; font-size:0.8rem; color:#4b5563;'>Status: <b>{t['status']}</b></span>"

            st.markdown(
                f"""
                <div style="border-bottom: 1px solid #e5e7eb; padding: 10px 0;">
                    {status_badge}
                    <div style="font-weight: bold; color: #111827; margin-bottom: 4px;">{t['threat_type']} {sev_badge}</div>
                    <div style="font-size: 0.85rem; color: #4b5563;">Source IP: <code>{t['ip_address']}</code> | Time: {t['timestamp']} | Signal: <b>{t['confidence']}%</b></div>
                    <div style="font-size: 0.85rem; color: #1f2937; margin-top: 4px; font-family: monospace; background:#f3f4f6; padding: 6px; border-radius: 4px;">{t['message']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("</div>", unsafe_allow_html=True)

with col_system:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🖥️ Console System Status")

    latest_runs = get_analyses_history(limit=1)
    latest_run_label = f"Run #{latest_runs[0]['id']} ({latest_runs[0]['filename']})" if latest_runs else "None yet"
    latency_txt = f"{avg_latency_ms:.1f} ms" if avg_latency_ms > 0 else "N/A (no batch yet)"

    st.markdown(
        f"""
        <div style="display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #e5e7eb;">
            <span>Core Pipeline:</span>
            <span style="color:#059669; font-weight:bold;">● READY</span>
        </div>
        <div style="display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #e5e7eb;">
            <span>Mean Batch Latency:</span>
            <span style="color:#4f46e5; font-family:'Share Tech Mono';">{latency_txt}</span>
        </div>
        <div style="display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #e5e7eb;">
            <span>Queue Status:</span>
            <span style="color:#111827;">{system_health}</span>
        </div>
        <div style="display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #e5e7eb;">
            <span>Latest Batch:</span>
            <span style="color:#4f46e5; font-size:0.85rem;">{latest_run_label}</span>
        </div>
        <div style="display: flex; justify-content: space-between; padding: 8px 0;">
            <span>Active Model:</span>
            <span style="color:#065f46; font-family:'Share Tech Mono';">Isolation Forest</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown("</div>", unsafe_allow_html=True)

    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("📋 Operator Audit Logs")

    audit_logs = get_audit_logs(limit=4)
    if not audit_logs:
        st.info("No system events logged.")
    else:
        for audit in audit_logs:
            st.markdown(
                f"""
                <div style="font-size: 0.8rem; border-bottom: 1px solid #e5e7eb; padding: 6px 0;">
                    <span style="color: #4b5563;">{audit['timestamp']}</span> |
                    <span style="color: #6366f1; font-weight:bold;">@{audit['username']}</span>:
                    <span style="color: #111827;">{audit['action']}</span>
                    <div style="color: #4b5563; font-size: 0.75rem; margin-top:2px;">{audit['details']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
    st.markdown("</div>", unsafe_allow_html=True)
