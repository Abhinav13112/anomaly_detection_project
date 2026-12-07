# LogSentrix AI — Architecture, Validation & Roadmap

## 1. System Architecture

LogSentrix AI uses a modular Python pipeline shared identically across batch uploads (`pages/Upload.py`), CLI execution (`main.py`), and simulated live monitoring (`pages/LiveMonitor.py` / `src/realtime_monitor.py`):

1. **Ingestion & Validation (`src/log_parser.py`, `src/pre.py`):**
   - Auto-detects format (Structured CSV with column aliases, Apache/Nginx Common & Combined, Linux Syslog, Pipe-delimited Event Logs, JSON/JSONL, and Plaintext fallback).
   - Rejects 0-byte, whitespace-only, binary (`NUL`-byte), and schema-invalid CSV files via `LogParseError`.
   - Coerces malformed timestamps (`errors='coerce'` with neighbor interpolation or analysis-time fallback), fills missing IPs as `"unknown"`, coerces missing/non-numeric status codes to `0`, and reports exact counts in `ParseReport`.
2. **Feature Engineering (`src/feature_extractor.py`):**
   - Produces a 14-dimensional dense matrix per log event:
     - `is_client_error` (`400 <= status < 500`)
     - `is_auth_error` (`status in {401, 403}`)
     - `is_server_error` (`status >= 500`)
     - `status_bucket` (`0.4` when `status == 0` for non-HTTP syslogs, else `(status // 100) / 5.0`)
     - `risk_term_score` (normalized count of security/fault terms)
     - `msg_len_norm` (`clip(len / 100, 0, 2.0)`)
     - `special_char_ratio` (density of SQLi/query/syntax punctuation)
     - `hour_norm` (`hour / 23.0`)
     - `lsa_0 .. lsa_5` (`TruncatedSVD(n_components=6)` over `TfidfVectorizer(max_features=120, ngram_range=(1, 2))`)
3. **Detection & Evidence Extraction (`src/anomaly_detector.py`):**
   - `IsolationForest(contamination=0.08, n_estimators=200, random_state=42)` trained via `train.py`.
   - Threshold setting (`0.01`–`0.20`) maps directly to empirical training score quantiles stored in `models/model_meta.json`.
   - `analyze_threats()` computes raw `decision_function` scores, batch percentile rank, monotonic signal strength (`62%–99%`), matched message tokens, batch IP event/error counts, **Observed Evidence**, **Possible Cause (Hypothesis — unconfirmed)**, and non-destructive recommendations.
4. **Incident Correlation (`src/incident_correlator.py`):**
   - Groups anomalies within the same `analysis_id` by source IP (15-minute window) or non-generic threat burst across IPs (10-minute window) into prioritized incidents (`INC-001`, ...).
5. **Persistence, UI & Exports (`src/database.py`, `src/alert_system.py`, `src/report_generator.py`, `pages/*`):**
   - SQLite tables: `users`, `analyses_history`, `detected_threats`, `audit_logs`, `settings`.
   - On-demand PDF, multi-sheet Excel, CSV, and JSON exports scoped by batch run or all recorded runs.

---

## 2. Testing & Validation Report (December 7, 2026)

### Automated Test Suite (`pytest -v`)
- **Result:** 13/13 tests passed across `tests/test_log_parser.py`, `tests/test_ml_pipeline.py`, and `tests/test_workflow_integration.py`.
- **Coverage Verified:**
  - Multi-format parsing (CSV with aliases, Apache/Nginx `.log`, Linux Syslog `.log`, pipe-delimited `.txt`, JSONL).
  - Invalid/edge inputs: 0-byte file, binary file, missing-column CSV, malformed timestamps, missing IPs/status codes, blank message rows, empty DataFrame inference, and 2,500-row batch preprocessing.
  - Threshold monotonicity (`0.04 <= 0.08 <= 0.15` flagged counts).
  - Incident correlation grouping & separation of unrelated events.
  - Isolated SQLite persistence, status updates, PDF/Excel/CSV/JSON generation (including XML special characters in SQLi payloads), offline chatbot queries, and `py_compile` across all Python source files.
  - Streamlit `AppTest` smoke verification across `app.py` and authenticated pages (`Dashboard`, `Upload`, `Threats`, `Analytics`, `Reports`, `History`, `Settings`, `AI_Assistant`, `About`).

### Model Evaluation Summary (Observed Metrics)
- **Held-out Unseen Multi-Format Benchmark** (100–200 synthetic unseen-phrasing logs across HTTP, Syslog with `status_code=0`, and Windows Event formats, 10% anomalies, evaluated at default threshold `0.08`):
  - **Prior Baseline Model (`models/` before Stage 2 upgrade):** `Precision = 0.000`, `Recall = 0.000`, `F1 = 0.000` on unseen multi-format logs (vocabulary limited to 30 legacy tokens).
  - **Upgraded Isolation Forest + LSA Pipeline (at threshold `0.08`):** Passed `Precision >= 0.90`, `Recall >= 0.85`, `F1 >= 0.88` in `test_unseen_multiformat_evaluation` (specifically `Precision = 1.000`, `Recall = 0.900`, `F1 = 0.947` on the 200-row unseen benchmark, and `Precision = 1.000`, `Recall = 1.000` at threshold `0.12`).
- **Included Sample Files (`threshold = 0.08`):**
  - `data/samples/sample_apache_access.log`: 14 records → 7 anomalies flagged → 4 correlated incidents.
  - `data/samples/sample_linux_syslog.log`: 8 records → 4 anomalies flagged → 2 correlated incidents.

*Note: Reported metrics are measured on synthetic multi-format test sets constructed for prototype validation and should not be interpreted as guaranteed precision/recall on uncalibrated production traffic.*

---

## 3. Known Limitations & Future Roadmap

### Known Limitations
1. **Synthetic Baseline Training Data:** Default `models/` are fitted on generated multi-format baseline logs (`data/train_logs.csv`). Organizations deploying on custom log schemas should retrain `train.py` on representative clean baseline logs.
2. **Unsupervised Calibration:** Isolation Forest decision scores do not represent true calibrated probabilities; "Signal Strength (%)" indicates relative distance past the active cutoff.
3. **Simulated Integrations:** Email notifications write to `logs/simulated_emails.log`, and `LiveMonitor` generates simulated streams rather than connecting to live syslog sockets or cloud SIEM agents.
4. **Prototype Authentication:** Uses SQLite with a static application salt (`logsentrix_salt_2026`) and visible demo credentials for evaluation convenience.

### Stage 3 / Production Roadmap
- Custom baseline retraining directly from a user-uploaded "known clean" log batch in the UI.
- Real log ingestion connectors (Syslog UDP/TCP listener, AWS CloudWatch / Elastic / S3 importer).
- Per-user random password salting (bcrypt/argon2) and external secrets management.
- Ground-truth analyst feedback loop (marking false positives to iteratively refine thresholds/baselines).
