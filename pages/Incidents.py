import html
import time
import pandas as pd
import streamlit as st

from src.authentication import has_role
from src.database import get_analyses_history, get_threats, update_threat_status
from src.incident_correlator import correlate_incidents
from src.ui_shell import init_page, render_severity_badge, render_status_badge

# 1. Shared Shell
init_page(
    title="Incidents",
    subtitle="Correlated security incidents grouped by source IP and time window with supporting event timelines.",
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
        st.markdown("<div class='ls-section-title'>No Correlated Incidents</div>", unsafe_allow_html=True)
        st.write("No flagged anomalies are available in this scope. Upload logs in **Log Analysis** to correlate incidents.")
        if st.button("Go to Log Analysis", type="primary"):
            st.switch_page("pages/Upload.py")
    st.stop()

threat_dicts = [dict(t) for t in threats]
incidents = correlate_incidents(threat_dicts)

# 3. Filters
with st.container(border=True):
    f1, f2 = st.columns(2)
    with f1:
        sev_filter = st.multiselect(
            "Filter by Severity",
            options=["Critical", "High", "Medium", "Low"],
            default=["Critical", "High", "Medium", "Low"],
        )
    with f2:
        status_filter = st.multiselect(
            "Filter by Investigation Status",
            options=["Open", "In Progress", "Resolved"],
            default=["Open", "In Progress", "Resolved"],
        )

filtered_incidents = [
    inc for inc in incidents
    if inc["severity"] in sev_filter and inc["status"] in status_filter
]

# 4. Incidents Table
with st.container(border=True):
    st.markdown(f"<div class='ls-section-title'>Correlated Incidents ({len(filtered_incidents)})</div>", unsafe_allow_html=True)
    if not filtered_incidents:
        st.info("No incidents match the selected filters.")
        st.stop()

    inc_table = pd.DataFrame([
        {
            "Incident ID": inc["incident_id"],
            "Incident Title": inc["title"],
            "Severity": inc["severity"],
            "Event Count": inc["event_count"],
            "Detection Timestamp": inc["start_time"],
            "Duration": inc["duration_str"],
            "Status": inc["status"],
        }
        for inc in filtered_incidents
    ])
    st.dataframe(inc_table, use_container_width=True, hide_index=True)

# 5. Incident Detail Panel
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Incident Investigation Detail</div>", unsafe_allow_html=True)
    inc_labels = [f"{inc['incident_id']} · [{inc['severity']}] {inc['title']}" for inc in filtered_incidents]
    chosen_label = st.selectbox("Inspect Incident", options=inc_labels)
    chosen_inc = filtered_incidents[inc_labels.index(chosen_label)]

    sev_badge = render_severity_badge(chosen_inc["severity"])
    stat_badge = render_status_badge(chosen_inc["status"])
    st.markdown(
        f"""
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px; flex-wrap:wrap; gap:8px;">
            <div style="font-size:1.05rem; font-weight:700; color:#111827;">{html.escape(chosen_inc['incident_id'])}: {html.escape(chosen_inc['title'])}</div>
            <div>{sev_badge} &nbsp; {stat_badge}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Event Count", chosen_inc["event_count"])
    m2.metric("First Detected", chosen_inc["start_time"])
    m3.metric("Duration", chosen_inc["duration_str"])
    m4.metric("Mean Signal", f"{chosen_inc['avg_confidence']}%")

    st.markdown(
        f"""
        <div class="ls-evidence-box">
            <strong style="color:#1E40AF;">Correlation Basis:</strong> {html.escape(chosen_inc['correlation_reason'])}<br>
            <strong>Involved Source IP(s) / Hosts:</strong> <code>{html.escape(', '.join(chosen_inc['source_ips']))}</code>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("<div style='font-size:0.85rem; font-weight:600; color:#111827; margin-bottom:6px;'>Supporting Events Timeline</div>", unsafe_allow_html=True)
    ev_df = pd.DataFrame(chosen_inc["events"])
    show_cols = [c for c in ["id", "timestamp", "ip_address", "status_code", "threat_type", "severity", "confidence", "status", "message"] if c in ev_df.columns]
    st.dataframe(ev_df[show_cols], use_container_width=True, hide_index=True)

    st.markdown("<div style='font-size:0.85rem; font-weight:600; color:#111827; margin:10px 0 6px 0;'>Recommended Investigation &amp; Mitigation Steps</div>", unsafe_allow_html=True)
    for step in chosen_inc["recommendations"]:
        st.markdown(
            f"<div class='ls-rec-item'><span style='color:#60A5FA; font-weight:700;'>›</span><span>{html.escape(step)}</span></div>",
            unsafe_allow_html=True,
        )

    # Bulk update investigation status for all events in this incident
    st.markdown("<hr style='margin:0.75rem 0; border:none; border-top:1px solid #E2E8F0;'>", unsafe_allow_html=True)
    c_sel, c_btn = st.columns([2, 1])
    status_opts = ["Open", "In Progress", "Resolved"]
    curr_idx = status_opts.index(chosen_inc["status"]) if chosen_inc["status"] in status_opts else 0
    with c_sel:
        new_inc_status = st.selectbox("Update Incident Status (all supporting alerts)", options=status_opts, index=curr_idx)
    with c_btn:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        update_inc_btn = st.button("Apply to Incident", type="primary", use_container_width=True)

    if update_inc_btn:
        if not has_role(["Admin", "Security Analyst"]):
            st.error("Access Denied: Viewers cannot modify incident status.")
        else:
            updated = 0
            for ev in chosen_inc["events"]:
                ev_id = ev.get("id")
                if ev_id is not None and update_threat_status(int(ev_id), new_inc_status, st.session_state.username):
                    updated += 1
            if updated > 0:
                st.success(f"Updated {updated} alert(s) in {chosen_inc['incident_id']} to '{new_inc_status}'.")
                time.sleep(0.25)
                st.rerun()
            else:
                st.warning("No database alert records were updated.")
