import html
import time
import pandas as pd
import streamlit as st

from src.authentication import has_role
from src.database import get_analyses_history, get_threats, update_threat_status
from src.ui_shell import (
    init_page,
    render_severity_badge,
    render_status_badge,
    split_xai_explanation,
)

# 1. Shared Shell
init_page(
    title="Threat Intelligence",
    subtitle="Inspect flagged anomalies with separated observed evidence, anomaly scores, hypotheses, and recommended actions.",
)

# 2. Scope Selection
runs = get_analyses_history(limit=50)
scope_options = ["All Recorded Runs"] + [
    f"Run #{r['id']} — {r['filename']} ({r['anomalies_count']} alerts)" for r in runs
]
default_idx = 0
saved_run_id = st.session_state.get("selected_analysis_id")
if saved_run_id is not None:
    for idx, opt in enumerate(scope_options):
        if opt.startswith(f"Run #{saved_run_id} —"):
            default_idx = idx
            break

selected_scope = st.selectbox("Analysis Scope", options=scope_options, index=default_idx)
selected_analysis_id = None
if selected_scope != "All Recorded Runs":
    selected_analysis_id = int(selected_scope.split(" — ")[0].replace("Run #", ""))
    st.session_state["selected_analysis_id"] = selected_analysis_id
else:
    st.session_state["selected_analysis_id"] = None

threats = get_threats(analysis_id=selected_analysis_id, limit=500)

if not threats:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>No Flagged Anomalies in Scope</div>", unsafe_allow_html=True)
        st.write("Upload a log file in **Log Analysis** or run the **Live Monitor** to populate threat intelligence.")
        if st.button("Go to Log Analysis", type="primary"):
            st.switch_page("pages/Upload.py")
    st.stop()

df = pd.DataFrame([dict(row) for row in threats])

# 3. Filters
with st.container(border=True):
    col_f1, col_f2, col_f3, col_f4 = st.columns(4)
    with col_f1:
        search_ip = st.text_input("Source IP / Host", placeholder="e.g. 203.0.113")
    with col_f2:
        filter_severity = st.multiselect(
            "Severity",
            options=["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"],
        )
    with col_f3:
        avail_types = sorted(df["threat_type"].dropna().unique().tolist())
        filter_type = st.multiselect("Threat Category", options=avail_types, default=avail_types)
    with col_f4:
        filter_status = st.multiselect(
            "Status",
            options=["Open", "In Progress", "Resolved"],
            default=["Open", "In Progress", "Resolved"],
        )

filtered_df = df.copy()
if search_ip:
    filtered_df = filtered_df[filtered_df["ip_address"].astype(str).str.contains(search_ip, case=False, na=False)]
if filter_severity:
    filtered_df = filtered_df[filtered_df["severity"].isin(filter_severity)]
if filter_type:
    filtered_df = filtered_df[filtered_df["threat_type"].isin(filter_type)]
if filter_status:
    filtered_df = filtered_df[filtered_df["status"].isin(filter_status)]

# 4. Two-column Investigation Layout
col_table, col_detail = st.columns([1.25, 1.0])

selected_row_id = None

with col_table:
    with st.container(border=True):
        st.markdown(f"<div class='ls-section-title'>Detected Anomalies ({len(filtered_df)})</div>", unsafe_allow_html=True)
        if filtered_df.empty:
            st.info("No anomalies match your current filters.")
        else:
            threat_options = [
                f"#{row['id']} · [{row['severity']}] {row['threat_type']} · {row['ip_address']}"
                for _, row in filtered_df.iterrows()
            ]
            selected_option = st.selectbox("Select record to inspect", options=threat_options)
            if selected_option:
                selected_row_id = int(selected_option.split(" · ")[0].replace("#", ""))

            display_cols = [
                c for c in ["id", "timestamp", "ip_address", "status_code", "threat_type", "severity", "confidence", "status"]
                if c in filtered_df.columns
            ]
            st.dataframe(
                filtered_df[display_cols].rename(columns={
                    "id": "ID",
                    "timestamp": "Timestamp",
                    "ip_address": "Source IP",
                    "status_code": "Code",
                    "threat_type": "Category",
                    "severity": "Severity",
                    "confidence": "Signal %",
                    "status": "Status",
                }),
                use_container_width=True,
                hide_index=True,
            )

with col_detail:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Structured Intelligence Details</div>", unsafe_allow_html=True)
        if not selected_row_id:
            st.info("Select an anomaly record on the left to inspect evidence and actions.")
        else:
            row = df[df["id"] == selected_row_id].iloc[0]
            sev_badge = render_severity_badge(str(row["severity"]))
            status_badge = render_status_badge(str(row["status"]))

            st.markdown(
                f"""
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; flex-wrap:wrap; gap:6px;">
                    <div style="font-size:1.05rem; font-weight:700; color:#111827;">#{row['id']} · {html.escape(str(row['threat_type']))}</div>
                    <div>{sev_badge} &nbsp; {status_badge}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Anomaly Score & Signal Strength
            raw_score = row.get("anomaly_score", 0.0)
            score_txt = f"{float(raw_score):.4f}" if pd.notna(raw_score) else "N/A"
            s1, s2 = st.columns(2)
            s1.metric("Anomaly Score (Isolation Forest)", score_txt)
            s2.metric("Signal Strength", f"{row['confidence']}%")

            # Relevant Indicators
            st.markdown(
                f"""
                <div class="ls-subtle-box" style="font-size:0.83rem;">
                    <strong>Relevant Indicators (Confirmed Log Fields)</strong><br>
                    • <b>Timestamp:</b> <code>{html.escape(str(row['timestamp']))}</code><br>
                    • <b>Source IP / Host:</b> <code>{html.escape(str(row['ip_address']))}</code><br>
                    • <b>Status Code:</b> <code>{html.escape(str(row['status_code']))}</code><br>
                    • <b>Raw Log Message:</b> <code>{html.escape(str(row['message']))}</code>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Observed Evidence vs Possible Causes
            evidence_items, hypothesis_txt = split_xai_explanation(row.get("xai_explanations"))
            ev_html = "".join(f"<li>{html.escape(item)}</li>" for item in evidence_items) if evidence_items else "<li>No feature signals recorded.</li>"
            st.markdown(
                f"""
                <div class="ls-evidence-box">
                    <strong style="color:#1E40AF;">Observed Evidence (Model &amp; Log Facts)</strong>
                    <ul style="margin:6px 0 0 18px; padding:0;">{ev_html}</ul>
                </div>
                <div class="ls-hypothesis-box">
                    <strong>Possible Causes (Unconfirmed Hypothesis)</strong><br>
                    {html.escape(hypothesis_txt.replace("Hypothesis (unconfirmed):", "").strip())}
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Recommended Actions
            st.markdown("<div style='font-size:0.85rem; font-weight:600; color:#111827; margin-bottom:6px;'>Recommended Actions (Analyst-Verified)</div>", unsafe_allow_html=True)
            remediation_items = str(row["remediation"]).replace("✔ ", "").split("\n")
            for item in remediation_items:
                if item.strip():
                    st.markdown(
                        f"<div class='ls-rec-item'><span style='color:#60A5FA; font-weight:700;'>›</span><span>{html.escape(item.strip())}</span></div>",
                        unsafe_allow_html=True,
                    )

            # Triage Status Update (RBAC enforced)
            st.markdown("<hr style='margin:0.75rem 0; border:none; border-top:1px solid #E2E8F0;'>", unsafe_allow_html=True)
            col_st, col_apply = st.columns([2, 1])
            status_opts = ["Open", "In Progress", "Resolved"]
            curr_idx = status_opts.index(row["status"]) if row["status"] in status_opts else 0
            with col_st:
                new_status = st.selectbox("Investigation Status", options=status_opts, index=curr_idx)
            with col_apply:
                st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
                apply_btn = st.button("Update", type="primary", use_container_width=True)

            if apply_btn:
                if not has_role(["Admin", "Security Analyst"]):
                    st.error("Access Denied: Viewers cannot modify alert status.")
                elif new_status == row["status"]:
                    st.info("Status is unchanged.")
                else:
                    if update_threat_status(selected_row_id, new_status, st.session_state.username):
                        st.success(f"Alert #{selected_row_id} updated to '{new_status}'.")
                        time.sleep(0.25)
                        st.rerun()
                    else:
                        st.error("Failed to update alert status.")
