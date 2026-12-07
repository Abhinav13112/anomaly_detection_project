import streamlit as st
from src.authentication import init_auth_state, load_custom_css, render_sidebar

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>ℹ️ ABOUT LOGSENTRIX AI</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>LogSentrix AI — Transforming System Logs into Actionable Intelligence.</p>",
    unsafe_allow_html=True,
)

# 4. Architecture Details
st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
st.subheader("🛠️ End-to-End Pipeline Architecture")

st.markdown("""
LogSentrix AI turns raw multi-format system logs into evidence-backed anomaly intelligence through seven integrated stages:

1. **Multi-Format Log Ingestion & Validation (`src/log_parser.py`, `src/pre.py`)**: Parses `.csv`, Apache/Nginx access logs, Linux syslogs, pipe-delimited event logs, JSON/JSONL, and plaintext logs into a normalized schema while surfacing skipped, missing, or malformed rows.
2. **Feature Engineering (`src/feature_extractor.py`)**: Combines TF-IDF + TruncatedSVD (LSA) text semantics with HTTP status class indicators, lexical fault/security token density, structural character ratios, and normalized time-of-day signals.
3. **Unsupervised ML Anomaly Detection (`src/anomaly_detector.py`)**: Runs a Scikit-Learn **Isolation Forest** model with calibrated threshold sensitivity configurable from the Settings console.
4. **Evidence-Grounded Explainability (`analyze_threats`)**: Connects every flagged anomaly to actual decision scores, batch percentile rank, matched message tokens, HTTP status codes, and source IP burst counts—explicitly separating **Observed Evidence** from **Possible Causes (Hypotheses)**.
5. **Incident Correlation (`src/incident_correlator.py`)**: Groups related anomalies into time-windowed incidents by source IP or distributed threat burst without merging unrelated log events.
6. **Qualified Recommendations & Analyst Workflow (`pages/Threats.py`)**: Presents human-verified investigation steps without executing destructive automatic actions.
7. **On-Demand Compliance Reporting (`src/report_generator.py`)**: Exports batch-scoped or global PDF, Excel, CSV, and JSON reports including executive metrics, incidents, evidence, and model limitations.
""")
st.markdown("</div>", unsafe_allow_html=True)

# 5. Technical Stack & Limitations
st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
st.subheader("📊 System Specifications & Known Limitations")

col_s1, col_s2 = st.columns(2)
with col_s1:
    st.markdown("""
    **Core Stack**
    - **UI & Visualizations**: Streamlit & Plotly Express
    - **ML Stack**: Scikit-Learn (`IsolationForest`, `TfidfVectorizer`, `TruncatedSVD`)
    - **Persistence**: SQLite3 with RBAC & Operator Audit Trail
    - **Exports**: ReportLab (PDF), OpenPyXL (Excel), CSV, JSON
    """)
with col_s2:
    st.markdown("""
    **Prototype Scope & Limitations**
    - Unsupervised anomaly scores measure statistical isolation, not calibrated ground-truth probability.
    - Threat categories and root-cause hypotheses require human analyst confirmation.
    - Email notifications (`logs/simulated_emails.log`) and live endpoint feeds are simulated for Stage 2 demonstration.
    """)
st.markdown("</div>", unsafe_allow_html=True)
