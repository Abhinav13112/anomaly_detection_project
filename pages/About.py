import streamlit as st
from src.ui_shell import init_page

# 1. Shared Shell
init_page(
    title="About",
    subtitle="Product overview, seven-stage detection architecture, stack, and prototype limitations.",
)

# 2. Product Introduction
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>LogSentrix AI — Transforming System Logs into Actionable Intelligence</div>", unsafe_allow_html=True)
    st.write(
        "LogSentrix AI is a log monitoring and anomaly investigation platform designed to help technical teams "
        "ingest multi-format system logs, detect unusual behavior with unsupervised machine learning, connect "
        "detections to verifiable log evidence, and export compliance-ready reports."
    )

# 3. Seven-Stage Architecture Flow
with st.container(border=True):
    st.markdown("<div class='ls-section-title'>Seven-Stage Pipeline Architecture</div>", unsafe_allow_html=True)
    stages = [
        ("1. Ingestion & Validation", "Parses CSV, Apache/Nginx, Syslog, pipe-delimited, and JSON/JSONL logs while surfacing malformed or skipped records."),
        ("2. Feature Engineering", "Extracts TF-IDF + TruncatedSVD (LSA) text components, HTTP status classes, lexical fault tokens, and structural ratios."),
        ("3. Anomaly Detection", "Evaluates records with a Scikit-Learn Isolation Forest calibrated to the active Settings sensitivity threshold."),
        ("4. Evidence Explainability", "Links each alert to decision scores, batch percentile rank, matched tokens, and IP burst counts."),
        ("5. Incident Correlation", "Groups related anomalies by source IP (15m window) or threat burst (10m window) into event timelines."),
        ("6. Action Guidance", "Separates observed facts from unconfirmed hypotheses and presents non-destructive next steps."),
        ("7. Audit Reporting", "Compiles batch-scoped PDF, multi-sheet Excel, CSV, and JSON exports with methodology notes."),
    ]
    cols_row1 = st.columns(4)
    for col, (head, desc) in zip(cols_row1, stages[:4]):
        with col:
            st.markdown(
                f"<div class='ls-subtle-box' style='min-height:115px;'><strong style='font-size:0.84rem; color:#1E40AF;'>{head}</strong><br>"
                f"<span style='font-size:0.78rem; color:#475569;'>{desc}</span></div>",
                unsafe_allow_html=True,
            )
    cols_row2 = st.columns(3)
    for col, (head, desc) in zip(cols_row2, stages[4:]):
        with col:
            st.markdown(
                f"<div class='ls-subtle-box' style='min-height:105px;'><strong style='font-size:0.84rem; color:#1E40AF;'>{head}</strong><br>"
                f"<span style='font-size:0.78rem; color:#475569;'>{desc}</span></div>",
                unsafe_allow_html=True,
            )

# 4. Capabilities, Stack & Limitations
c_cap, c_stack, c_lim = st.columns(3)

with c_cap:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Core Capabilities</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <div style="font-size:0.82rem; color:#475569; line-height:1.6;">
            • Multi-format log parsing &amp; schema validation<br>
            • Configurable threshold sensitivity<br>
            • Evidence vs. hypothesis separation<br>
            • Time-window incident correlation<br>
            • Role-based access &amp; audit logging<br>
            • On-demand PDF, Excel, CSV, JSON exports
            </div>
            """,
            unsafe_allow_html=True,
        )

with c_stack:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Technology Stack</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <div style="font-size:0.82rem; color:#475569; line-height:1.6;">
            • <b>Interface:</b> Streamlit &amp; Plotly<br>
            • <b>ML Pipeline:</b> Scikit-Learn (IsolationForest, TF-IDF, TruncatedSVD)<br>
            • <b>Data Processing:</b> Pandas &amp; NumPy<br>
            • <b>Storage:</b> SQLite3<br>
            • <b>Reporting:</b> ReportLab &amp; OpenPyXL
            </div>
            """,
            unsafe_allow_html=True,
        )

with c_lim:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Prototype Limitations</div>", unsafe_allow_html=True)
        st.markdown(
            """
            <div style="font-size:0.82rem; color:#475569; line-height:1.6;">
            • Baseline model is trained on synthetic multi-format logs rather than a production log lake.<br>
            • Signal Strength reflects relative isolation margin, not calibrated probability.<br>
            • Live Monitor and email alerts are simulated.<br>
            • No automatic remediation is executed without analyst confirmation.
            </div>
            """,
            unsafe_allow_html=True,
        )
