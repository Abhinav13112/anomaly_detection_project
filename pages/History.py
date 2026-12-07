import pandas as pd
import streamlit as st
from src.authentication import init_auth_state, load_custom_css, render_sidebar
from src.database import get_analyses_history, get_audit_logs

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>📁 AUDIT HISTORY & RUNS</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Review batch log analysis runs, parse diagnostics, and operator activity logs.</p>",
    unsafe_allow_html=True,
)

# 4. Tabs
tab_runs, tab_audits = st.tabs(["📂 Log Analysis Runs", "📋 User Action Audit Trail"])

with tab_runs:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("Previous Log Batch Analyses")

    runs = get_analyses_history(limit=100)
    if not runs:
        st.info("No log analysis history found yet. Upload a log file on the Upload page to run analysis.")
    else:
        df_raw = pd.DataFrame([dict(r) for r in runs])
        display_df = pd.DataFrame({
            "Run ID": df_raw["id"],
            "Filename": df_raw["filename"],
            "Format": df_raw.get("source_format", "CSV"),
            "Execution Time": df_raw["upload_time"],
            "Valid Logs": df_raw["total_logs"],
            "Skipped": df_raw.get("skipped_rows", 0),
            "Anomalies": df_raw["anomalies_count"],
            "Mean Signal (%)": df_raw["accuracy"],
            "Risk Index": df_raw["risk_score"],
            "Latency (ms)": df_raw.get("processing_ms", 0.0),
            "Status": df_raw["status"],
        })

        st.dataframe(
            display_df.style.map(
                lambda val: "color: #dc2626; font-weight: bold;"
                if isinstance(val, (int, float)) and val > 75
                else ("color: #059669; font-weight: bold;" if val == "Completed" else ""),
                subset=["Risk Index", "Status"],
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("</div>", unsafe_allow_html=True)

with tab_audits:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("Console Operator Logs (RBAC Logged)")

    audits = get_audit_logs(limit=200)
    if not audits:
        st.info("No operator actions recorded.")
    else:
        df_audits = pd.DataFrame([dict(a) for a in audits])
        df_audits = df_audits.rename(columns={
            "timestamp": "Timestamp",
            "username": "Operator User",
            "action": "Action Triggered",
            "details": "Detail Summary",
        })

        search_user = st.text_input("Filter by Operator Name:", placeholder="e.g. admin")
        filtered_audits = df_audits
        if search_user:
            filtered_audits = df_audits[df_audits["Operator User"].str.contains(search_user, case=False, na=False)]

        st.dataframe(
            filtered_audits.style.map(
                lambda val: "color: #6366f1; font-weight: bold;"
                if val in ["DB_INIT", "CREATE_USER", "CHANGE_SETTING", "RESET_HISTORY"]
                else ("color: #4f46e5; font-weight: bold;" if val in ["RUN_ANALYSIS", "UPDATE_THREAT"] else ""),
                subset=["Action Triggered"],
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("</div>", unsafe_allow_html=True)
