import pandas as pd
import streamlit as st

from src.database import get_analyses_history, get_audit_logs
from src.ui_shell import init_page

# 1. Shared Shell
init_page(
    title="Audit History",
    subtitle="Inspect completed batch log analysis runs and operator audit trail records.",
)

tab_runs, tab_audits = st.tabs(["Batch Analysis Runs", "Operator Audit Trail"])

with tab_runs:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Recorded Log Analysis Runs</div>", unsafe_allow_html=True)
        runs = get_analyses_history(limit=100)
        if not runs:
            st.info("No analysis runs recorded yet. Upload a log file in **Log Analysis**.")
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
            st.dataframe(display_df, use_container_width=True, hide_index=True)

with tab_audits:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Operator Audit Log (RBAC)</div>", unsafe_allow_html=True)
        audits = get_audit_logs(limit=200)
        if not audits:
            st.info("No operator actions recorded.")
        else:
            df_audits = pd.DataFrame([dict(a) for a in audits]).rename(columns={
                "timestamp": "Timestamp",
                "username": "Operator",
                "action": "Action",
                "details": "Details",
            })
            search_user = st.text_input("Filter by operator", placeholder="e.g. admin")
            filtered_audits = df_audits
            if search_user:
                filtered_audits = df_audits[df_audits["Operator"].str.contains(search_user, case=False, na=False)]
            st.dataframe(filtered_audits, use_container_width=True, hide_index=True)
