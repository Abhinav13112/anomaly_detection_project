# LogSentrix AI

**Transforming System Logs into Actionable Intelligence**

LogSentrix AI is an interactive anomaly detection and log investigation prototype built with Python, Scikit-Learn, SQLite, Plotly, and Streamlit. It ingests multi-format system logs, detects unusual records using an unsupervised Isolation Forest pipeline, links anomalies to observed log evidence, correlates related events into incident timelines, and generates structured audit reports.

---

## Core Workflow

```text
System Logs (.csv / .log / .txt / .json / .jsonl)
   → Log Parsing & Validation (src/log_parser.py, src/pre.py)
   → Feature Engineering (src/feature_extractor.py)
   → Isolation Forest Anomaly Detection (src/anomaly_detector.py)
   → Evidence-Grounded XAI & Hypotheses (src/anomaly_detector.py)
   → Incident Grouping & Timelines (src/incident_correlator.py)
   → Qualified Recommendations & Exports (pages/Threats.py, src/report_generator.py)
```

---

## Key Capabilities

- **Multi-Format Log Ingestion & Validation:** Supports structured CSV (with column alias mapping), Apache/Nginx Common & Combined access logs, Linux syslogs, pipe-delimited event logs, JSON/JSONL, and plaintext fallback with explicit parse diagnostics (valid vs. skipped rows, coerced timestamps, binary/empty file rejection).
- **Unsupervised ML Anomaly Detection:** Combines `TfidfVectorizer` + `TruncatedSVD` (6 LSA components), HTTP status code class indicators, lexical fault/security token density, structural character ratios, and normalized time-of-day features inside a Scikit-Learn `IsolationForest` model (`models/model.pkl`). Sensitivity threshold (`0.01`–`0.20`) is configurable in Settings and calibrated against training score quantiles (`models/model_meta.json`).
- **Evidence-Grounded Explainability:** Every flagged anomaly displays its Isolation Forest `decision_function` score, batch percentile rank, matched message tokens, status code, and source IP frequency—explicitly separating **Observed Evidence** from **Possible Causes (Hypotheses)**.
- **Incident Correlation & Timelines:** Groups related anomalies by source IP (15-minute window) or distributed non-generic threat bursts (10-minute window) while keeping unrelated events separate.
- **Role-Based Console & Audit Trail:** `Admin`, `Security Analyst`, and `Viewer` roles backed by SQLite (`database/logsentrix.db`) with operator audit logging.
- **On-Demand Reporting:** Exports batch-scoped or global PDF (ReportLab), multi-sheet Excel (OpenPyXL), CSV, and structured JSON reports containing executive metrics, correlated incidents, evidence excerpts, qualified next steps, and model limitations.

---

## Project Structure

```text
logsentrix_project/
├── app.py                          # Streamlit entry point & auth routing
├── main.py                         # CLI batch pipeline runner
├── train.py                        # Offline ML baseline training script
├── requirements.txt                # Pinned Python dependencies
├── data/
│   ├── train_logs.csv              # Synthetic multi-format training baseline
│   ├── logs.csv                    # Synthetic CLI sample dataset
│   └── samples/                    # Ready-to-test Apache & Syslog sample files
├── models/                         # Saved vectorizer, encoder, SVD, IsolationForest, metadata
├── pages/                          # Streamlit multi-page console (10 pages)
├── src/
│   ├── log_parser.py               # Multi-format parser & validator
│   ├── pre.py                      # Unified preprocessor
│   ├── feature_extractor.py        # TF-IDF + LSA + structural feature pipeline
│   ├── anomaly_detector.py         # IsolationForest inference & evidence XAI
│   ├── incident_correlator.py      # Time-window & entity incident grouping
│   ├── alert_system.py             # DB persistence, simulated email log, browser audio
│   ├── database.py                 # SQLite schema & queries
│   ├── authentication.py           # Login UI, RBAC guards, sidebar
│   ├── realtime_monitor.py         # Simulated live stream evaluator
│   ├── report_generator.py         # PDF, Excel, CSV, JSON export compiler
│   └── chatbot.py                  # Offline SQLite- & rule-backed assistant
├── tests/                          # Automated pytest unit & integration tests
└── docs/
    └── ARCHITECTURE_AND_VALIDATION.md
```

---

## Quick Start (Local)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Optional: retrain baseline models
python train.py

# Run Streamlit console
streamlit run app.py
```

### Demo Accounts (Prototype Only)
- **Admin:** `admin` / `admin123`
- **Security Analyst:** `analyst` / `analyst123`
- **Viewer:** `viewer` / `viewer123`

### Running Tests

```bash
pytest -v
```

---

## Known Limitations

- The anomaly detection model is trained on a synthetic multi-format baseline (`data/train_logs.csv`) rather than a production enterprise log lake; environment-specific tuning or retraining on clean local baselines is recommended before production use.
- Email alerts (`logs/simulated_emails.log`) and the Live Stream Monitor are simulated for prototype demonstration.
- Threat categories and root-cause statements are pattern-assisted hypotheses and require human verification; LogSentrix AI does not execute automated firewall or system remediation.
