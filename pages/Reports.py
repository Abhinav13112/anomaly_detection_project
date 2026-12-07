import os
import streamlit as st

from src.authentication import init_auth_state, load_custom_css, render_sidebar
from src.database import get_analyses_history, get_kpis, get_threats
from src.incident_correlator import correlate_incidents
from src.report_generator import (
    LIMITATIONS_TEXT,
    generate_csv_report,
    generate_excel_report,
    generate_json_report,
    generate_pdf_report,
)

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>📥 SECURITY AUDIT REPORTS</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Compile on-demand PDF, Excel, CSV, and JSON reports grounded in actual analysis results.</p>",
    unsafe_allow_html=True,
)

# 4. Scope selector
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

selected_scope = st.selectbox("Report Scope:", options=scope_options, index=default_idx)
selected_analysis_id = None
if selected_scope != "All Recorded Runs":
    selected_analysis_id = int(selected_scope.split(" — ")[0].replace("Run #", ""))
    st.session_state["selected_analysis_id"] = selected_analysis_id
else:
    st.session_state["selected_analysis_id"] = None

kpis = get_kpis(analysis_id=selected_analysis_id)
threats = get_threats(analysis_id=selected_analysis_id, limit=2000)
threat_dicts = [dict(t) for t in threats]
incidents = correlate_incidents(threat_dicts)

# 5. Summary Preview & On-Demand Compilation
st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
st.subheader("📊 Report Scope Preview")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Logs in Scope", f"{kpis['total_logs']:,}")
c2.metric("Anomalies", len(threat_dicts))
c3.metric("Correlated Incidents", len(incidents))
c4.metric("Open Alerts", kpis["open_threats"])

st.info(f"ℹ️ {LIMITATIONS_TEXT}")

scope_key = f"run_{selected_analysis_id}_{len(threat_dicts)}_{kpis['open_threats']}"
if st.button("🛠️ Compile Export Files", use_container_width=True):
    os.makedirs("reports", exist_ok=True)
    suffix = f"run_{selected_analysis_id}" if selected_analysis_id is not None else "all_runs"
    pdf_path = generate_pdf_report(
        kpis,
        threat_dicts,
        os.path.join("reports", f"logsentrix_{suffix}.pdf"),
        incidents=incidents,
        scope_label=selected_scope,
    )
    xlsx_path = generate_excel_report(
        kpis,
        threat_dicts,
        os.path.join("reports", f"logsentrix_{suffix}.xlsx"),
        incidents=incidents,
        scope_label=selected_scope,
    )
    csv_path = generate_csv_report(
        threat_dicts,
        os.path.join("reports", f"logsentrix_{suffix}.csv"),
    )
    json_path = generate_json_report(
        threat_dicts,
        os.path.join("reports", f"logsentrix_{suffix}.json"),
        summary_stats=kpis,
        incidents=incidents,
        scope_label=selected_scope,
    )
    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()
    with open(xlsx_path, "rb") as f:
        xlsx_bytes = f.read()
    with open(csv_path, "rb") as f:
        csv_bytes = f.read()
    with open(json_path, "rb") as f:
        json_bytes = f.read()

    st.session_state["compiled_reports"] = {
        "scope_key": scope_key,
        "suffix": suffix,
        "pdf": pdf_bytes,
        "xlsx": xlsx_bytes,
        "csv": csv_bytes,
        "json": json_bytes,
    }
    st.success("Reports compiled successfully and ready for download.")

st.markdown("</div>", unsafe_allow_html=True)

compiled = st.session_state.get("compiled_reports")
if compiled and compiled.get("scope_key") == scope_key:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("⬇️ Download Compiled Reports")

    col_pdf, col_xlsx = st.columns(2)
    col_csv, col_json = st.columns(2)
    suffix = compiled["suffix"]

    with col_pdf:
        st.markdown(
            "<div style='background:rgba(99,102,241,0.04); border:1px dashed rgba(139,92,246,0.3); border-radius:8px; padding:14px; text-align:center; margin-bottom:12px;'>"
            "<div style='font-size:2.4rem;'>📕</div>"
            "<h4 style='margin:4px 0;'>Executive PDF Report</h4>"
            "<span style='font-size:0.8rem; color:#4b5563;'>KPIs, correlated incidents, evidence excerpts, recommendations, and limitations.</span>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.download_button(
            label="Download PDF Report",
            data=compiled["pdf"],
            file_name=f"logsentrix_{suffix}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

    with col_xlsx:
        st.markdown(
            "<div style='background:rgba(99,102,241,0.04); border:1px dashed rgba(139,92,246,0.3); border-radius:8px; padding:14px; text-align:center; margin-bottom:12px;'>"
            "<div style='font-size:2.4rem;'>📗</div>"
            "<h4 style='margin:4px 0;'>Multi-Sheet Excel Workbook</h4>"
            "<span style='font-size:0.8rem; color:#4b5563;'>Summary, Correlated Incidents, Alerts, and Remediation sheets.</span>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.download_button(
            label="Download Excel Sheet",
            data=compiled["xlsx"],
            file_name=f"logsentrix_{suffix}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            use_container_width=True,
        )

    with col_csv:
        st.markdown(
            "<div style='background:rgba(99,102,241,0.04); border:1px dashed rgba(139,92,246,0.3); border-radius:8px; padding:14px; text-align:center; margin-bottom:12px;'>"
            "<div style='font-size:2.4rem;'>📄</div>"
            "<h4 style='margin:4px 0;'>CSV Alerts Table</h4>"
            "<span style='font-size:0.8rem; color:#4b5563;'>Flat CSV export of flagged anomalies, scores, and XAI explanations.</span>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.download_button(
            label="Download CSV File",
            data=compiled["csv"],
            file_name=f"logsentrix_{suffix}.csv",
            mime="text/csv",
            use_container_width=True,
        )

    with col_json:
        st.markdown(
            "<div style='background:rgba(99,102,241,0.04); border:1px dashed rgba(139,92,246,0.3); border-radius:8px; padding:14px; text-align:center; margin-bottom:12px;'>"
            "<div style='font-size:2.4rem;'>🌐</div>"
            "<h4 style='margin:4px 0;'>Structured JSON Export</h4>"
            "<span style='font-size:0.8rem; color:#4b5563;'>Machine-readable metadata, incidents, threat records, and limitations.</span>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.download_button(
            label="Download JSON File",
            data=compiled["json"],
            file_name=f"logsentrix_{suffix}.json",
            mime="application/json",
            use_container_width=True,
        )

    st.markdown("</div>", unsafe_allow_html=True)
