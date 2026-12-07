import time
import pandas as pd
import streamlit as st

from src.authentication import (
    has_role,
    init_auth_state,
    load_custom_css,
    render_sidebar,
)
from src.database import get_analyses_history, get_threats, update_threat_status
from src.incident_correlator import correlate_incidents

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>🚨 THREAT & INCIDENT INVESTIGATION</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Investigate correlated incidents, inspect evidence-backed XAI explanations, and track remediation status.</p>",
    unsafe_allow_html=True,
)

# 4. Batch Run Scope Filter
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

selected_scope = st.selectbox("Investigation Scope:", options=scope_options, index=default_idx)
selected_analysis_id = None
if selected_scope != "All Recorded Runs":
    selected_analysis_id = int(selected_scope.split(" — ")[0].replace("Run #", ""))
    st.session_state["selected_analysis_id"] = selected_analysis_id
else:
    st.session_state["selected_analysis_id"] = None

# 5. Fetch Threat Logs
threats = get_threats(analysis_id=selected_analysis_id, limit=500)

if not threats:
    st.markdown("<div class='cyber-card' style='text-align:center;'>", unsafe_allow_html=True)
    st.subheader("🟢 Security Alerts Queue Clear")
    st.write("No threat incidents recorded for this scope. Upload logs on the Ingest page or run the Live Monitor.")
    if st.button("Go to Log Ingest", use_container_width=True):
        st.switch_page("pages/Upload.py")
    st.markdown("</div>", unsafe_allow_html=True)
    st.stop()

df = pd.DataFrame([dict(row) for row in threats])
threat_dicts = df.to_dict("records")
incidents = correlate_incidents(threat_dicts)

# 6. Tabs: Incidents Timeline vs Individual Alert Queue
tab_incidents, tab_alerts = st.tabs([
    f"🧩 Correlated Incidents ({len(incidents)})",
    f"🚨 Alert Queue & Triage ({len(df)})",
])

with tab_incidents:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🧩 Grouped Security Incidents & Event Timelines")
    st.caption(
        "Events from the same source IP within 15 minutes or same non-generic threat category within 10 minutes are grouped into one incident."
    )

    if not incidents:
        st.info("No correlated incidents available.")
    else:
        inc_labels = [
            f"{inc['incident_id']} | [{inc['severity']}] {inc['title']}" for inc in incidents
        ]
        chosen_inc_label = st.selectbox("Select Incident Timeline to Inspect:", options=inc_labels)
        chosen_inc = incidents[inc_labels.index(chosen_inc_label)]

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Severity", chosen_inc["severity"])
        c2.metric("Events", chosen_inc["event_count"])
        c3.metric("Duration", chosen_inc["duration_str"])
        c4.metric("Mean Signal", f"{chosen_inc['avg_confidence']}%")

        st.info(f"**Correlation Basis:** {chosen_inc['correlation_reason']}")
        st.write(f"**Window:** `{chosen_inc['start_time']}` → `{chosen_inc['end_time']}` | **Source IP(s):** `{', '.join(chosen_inc['source_ips'])}`")

        st.write("**Chronological Event Timeline:**")
        ev_df = pd.DataFrame(chosen_inc["events"])
        timeline_cols = [c for c in ["timestamp", "ip_address", "status_code", "threat_type", "severity", "confidence", "message"] if c in ev_df.columns]
        st.dataframe(ev_df[timeline_cols], use_container_width=True, hide_index=True)

        st.write("✔️ **Recommended Investigation & Mitigation Steps (Unconfirmed Until Verified):**")
        for step in chosen_inc["recommendations"]:
            st.markdown(
                f"<div class='rec-item'><span class='rec-item-icon'>✔</span><span>{step}</span></div>",
                unsafe_allow_html=True,
            )

    st.markdown("</div>", unsafe_allow_html=True)

with tab_alerts:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🔍 Filter Alerts Queue")

    col_f1, col_f2, col_f3, col_f4 = st.columns(4)
    with col_f1:
        search_ip = st.text_input("Search Source IP", placeholder="e.g. 198.51.")
    with col_f2:
        filter_severity = st.multiselect(
            "Severity",
            options=["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"],
        )
    with col_f3:
        avail_types = sorted(df["threat_type"].dropna().unique().tolist())
        filter_type = st.multiselect("Threat Type", options=avail_types, default=avail_types)
    with col_f4:
        filter_status = st.multiselect(
            "Incident Status",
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

    st.write(f"Showing **{len(filtered_df)}** threat alerts matching filters.")
    st.markdown("</div>", unsafe_allow_html=True)

    col_table, col_actions = st.columns([5, 3])

    with col_table:
        st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
        st.subheader("🖥️ Alerts Datagrid")

        selected_row_id = None
        if filtered_df.empty:
            st.info("No threats match your current filters.")
        else:
            threat_options = [
                f"#{row['id']} - [{row['severity']}] {row['threat_type']} | IP: {row['ip_address']}"
                for _, row in filtered_df.iterrows()
            ]
            selected_option = st.selectbox("Select Alert to Investigate & Triage:", options=threat_options)
            if selected_option:
                selected_row_id = int(selected_option.split(" - ")[0].replace("#", ""))

            display_cols = [
                c for c in ["id", "timestamp", "ip_address", "status_code", "threat_type", "severity", "confidence", "status"]
                if c in filtered_df.columns
            ]
            st.dataframe(
                filtered_df[display_cols].style.map(
                    lambda val: "color: #dc2626; font-weight: bold;"
                    if val == "Critical"
                    else (
                        "color: #ea580c; font-weight: bold;"
                        if val == "High"
                        else (
                            "color: #059669; font-weight: bold;"
                            if val == "Resolved"
                            else ("color: #ca8a04; font-weight: bold;" if val == "In Progress" else "")
                        )
                    ),
                    subset=["severity", "status"],
                ),
                use_container_width=True,
                hide_index=True,
            )
        st.markdown("</div>", unsafe_allow_html=True)

    with col_actions:
        st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
        st.subheader("🛡️ Evidence & Action Panel")

        if not selected_row_id:
            st.info("Select an alert from the datagrid to view evidence and recommendations.")
        else:
            threat_row = df[df["id"] == selected_row_id].iloc[0]

            sev_color = {
                "Critical": "#dc2626",
                "High": "#ea580c",
                "Medium": "#ca8a04",
                "Low": "#2563eb",
            }.get(threat_row["severity"], "#4f46e5")

            st.markdown(
                f"""
                <div style="border-left: 4px solid {sev_color}; padding-left: 12px; margin-bottom: 14px;">
                    <div style="font-size:0.8rem; color:#4b5563; text-transform:uppercase;">{threat_row['severity']} Threat Vector</div>
                    <h4 style="margin:2px 0; color:#111827;">{threat_row['threat_type']}</h4>
                    <span style="font-size:0.85rem; color:#374151;">
                        Signal Strength: <b>{threat_row['confidence']}%</b> |
                        Source IP: <code>{threat_row['ip_address']}</code> |
                        Status Code: <b>{threat_row['status_code']}</b>
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )

            st.markdown(
                "<div style='background:#f8fafc; border:1px solid #e2e8f0; padding:10px; border-radius:6px; margin-bottom:14px;'>",
                unsafe_allow_html=True,
            )
            st.write("📖 **Explainable AI Evidence & Hypothesis:**")
            st.write(threat_row.get("xai_explanations") or "No detailed explanation recorded for this legacy alert.")
            st.write(f"**Log Message:** `{threat_row['message']}`")
            st.markdown("</div>", unsafe_allow_html=True)

            st.write("✔️ **Recommended Next Steps:**")
            remediation_items = str(threat_row["remediation"]).replace("✔ ", "").split("\n")
            for item in remediation_items:
                if item.strip():
                    st.markdown(
                        f"<div class='rec-item'><span class='rec-item-icon'>✔</span><span>{item.strip()}</span></div>",
                        unsafe_allow_html=True,
                    )

            st.markdown("---")
            st.subheader("⚙️ Incident Status Update")
            col_status_select, col_status_submit = st.columns([2, 1])
            with col_status_select:
                status_opts = ["Open", "In Progress", "Resolved"]
                status_index = status_opts.index(threat_row["status"]) if threat_row["status"] in status_opts else 0
                new_status = st.selectbox("Change Status:", options=status_opts, index=status_index)
            with col_status_submit:
                st.write(" ")
                st.write(" ")
                update_btn = st.button("Apply", use_container_width=True)

            if update_btn:
                if not has_role(["Admin", "Security Analyst"]):
                    st.error("🚫 Access Denied: Viewers cannot modify incident status.")
                elif new_status == threat_row["status"]:
                    st.warning("Status is unchanged.")
                else:
                    if update_threat_status(selected_row_id, new_status, st.session_state.username):
                        st.success(f"Alert #{selected_row_id} updated to '{new_status}'!")
                        time.sleep(0.3)
                        st.rerun()
                    else:
                        st.error("Failed to update status.")

        st.markdown("</div>", unsafe_allow_html=True)
