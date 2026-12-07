import os
from datetime import datetime
import pandas as pd
import streamlit as st

from src.database import get_analyses_history, get_kpis, get_threats
from src.incident_correlator import correlate_incidents
from src.report_generator import (
    LIMITATIONS_TEXT,
    generate_csv_report,
    generate_excel_report,
    generate_json_report,
    generate_pdf_report,
)
from src.ui_shell import init_page

# 1. Shared Shell
init_page(
    title="Reports",
    subtitle="Compile and export evidence-backed PDF, Excel, CSV, and JSON compliance reports.",
)

# 2. Scope Selector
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

selected_scope = st.selectbox("Report Scope", options=scope_options, index=default_idx)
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

# 3. Report Metadata & Export Action
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Report Scope Summary</div>", unsafe_allow_html=True)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Logs in Scope", f"{kpis['total_logs']:,}")
    m2.metric("Flagged Anomalies", len(threat_dicts))
    m3.metric("Correlated Incidents", len(incidents))
    m4.metric("Open Alerts", kpis["open_threats"])

    st.caption(LIMITATIONS_TEXT)

    scope_key = f"run_{selected_analysis_id}_{len(threat_dicts)}_{kpis['open_threats']}"
    if st.button("Compile Export Files", type="primary", use_container_width=False):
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
            "compiled_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "pdf": pdf_bytes,
            "xlsx": xlsx_bytes,
            "csv": csv_bytes,
            "json": json_bytes,
        }
        st.success(f"Export files compiled at {st.session_state['compiled_reports']['compiled_at']}.")

# 4. Available Report Formats & Download Actions
compiled = st.session_state.get("compiled_reports")
is_ready = bool(compiled and compiled.get("scope_key") == scope_key)

with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Available Report Formats</div>", unsafe_allow_html=True)
    if not is_ready:
        st.info("Click **Compile Export Files** above to generate up-to-date downloads for the selected scope.")

    c1, c2 = st.columns(2)
    c3, c4 = st.columns(2)

    with c1:
        st.markdown(
            "<div class='ls-subtle-box'><strong>Executive PDF Report</strong><br>"
            "<span style='font-size:0.8rem; color:#475569;'>Summary KPIs, correlated incidents, evidence excerpts, recommendations, and limitations.</span></div>",
            unsafe_allow_html=True,
        )
        if is_ready:
            st.download_button(
                "Download PDF",
                data=compiled["pdf"],
                file_name=f"logsentrix_{compiled['suffix']}.pdf",
                mime="application/pdf",
                use_container_width=True,
            )

    with c2:
        st.markdown(
            "<div class='ls-subtle-box'><strong>Multi-Sheet Excel Workbook</strong><br>"
            "<span style='font-size:0.8rem; color:#475569;'>Executive Summary, Correlated Incidents, Security Alerts, and Remediation Guide sheets.</span></div>",
            unsafe_allow_html=True,
        )
        if is_ready:
            st.download_button(
                "Download Excel",
                data=compiled["xlsx"],
                file_name=f"logsentrix_{compiled['suffix']}.xlsx",
                mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                use_container_width=True,
            )

    with c3:
        st.markdown(
            "<div class='ls-subtle-box'><strong>CSV Alerts Table</strong><br>"
            "<span style='font-size:0.8rem; color:#475569;'>Flat CSV dataset of flagged anomalies, scores, and XAI explanations.</span></div>",
            unsafe_allow_html=True,
        )
        if is_ready:
            st.download_button(
                "Download CSV",
                data=compiled["csv"],
                file_name=f"logsentrix_{compiled['suffix']}.csv",
                mime="text/csv",
                use_container_width=True,
            )

    with c4:
        st.markdown(
            "<div class='ls-subtle-box'><strong>Structured JSON Export</strong><br>"
            "<span style='font-size:0.8rem; color:#475569;'>Machine-readable metadata, incidents, threat findings, and limitations.</span></div>",
            unsafe_allow_html=True,
        )
        if is_ready:
            st.download_button(
                "Download JSON",
                data=compiled["json"],
                file_name=f"logsentrix_{compiled['suffix']}.json",
                mime="application/json",
                use_container_width=True,
            )

# 5. Generated Report History on Disk
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Generated Report Files</div>", unsafe_allow_html=True)
    report_rows = []
    if os.path.exists("reports"):
        for fname in sorted(os.listdir("reports")):
            fpath = os.path.join("reports", fname)
            if os.path.isfile(fpath):
                stat = os.stat(fpath)
                report_rows.append({
                    "Filename": fname,
                    "Format": os.path.splitext(fname)[1].lstrip(".").upper(),
                    "Size (KB)": round(stat.st_size / 1024.0, 2),
                    "Last Generated": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                })
    if not report_rows:
        st.caption("No compiled report files in workspace yet.")
    else:
        st.dataframe(pd.DataFrame(report_rows), use_container_width=True, hide_index=True)
