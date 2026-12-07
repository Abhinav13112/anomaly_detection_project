import re
from datetime import datetime
from src.database import get_analyses_history, get_kpis, get_threats
from src.incident_correlator import correlate_incidents

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class SecurityChatbot:
    """Offline rule- and database-backed security investigation assistant."""

    def __init__(self):
        pass

    def get_response(self, query: str) -> str:
        """Answers operator queries using live SQLite findings, correlated incidents, and SIEM references."""
        q_lower = query.lower().strip()

        # 1. Specific IP lookup in recorded threats
        ip_match = IPV4_RE.search(query)
        if ip_match:
            target_ip = ip_match.group(0)
            threats = [dict(t) for t in get_threats(limit=500)]
            ip_threats = [t for t in threats if t.get("ip_address") == target_ip]
            if not ip_threats:
                return f"ℹ️ No anomalies recorded in the database for IP `{target_ip}`."
            incidents = correlate_incidents(ip_threats)
            resp = f"### 🔍 Investigation Summary for `{target_ip}`\n\n"
            resp += f"- **Flagged Anomalies:** {len(ip_threats)}\n"
            resp += f"- **Correlated Incidents:** {len(incidents)}\n\n"
            for t in ip_threats[:5]:
                resp += (
                    f"- **[{t['severity']}] {t['threat_type']}** at `{t['timestamp']}` "
                    f"(Status `{t['status_code']}`, Signal `{t['confidence']}%`)\n"
                    f"  - Log: `{t['message']}`\n"
                    f"  - Evidence: {t.get('xai_explanations') or 'N/A'}\n"
                )
            return resp

        # 2. Incident summary
        if any(w in q_lower for w in ["incident", "correlat", "group", "timeline"]):
            threats = [dict(t) for t in get_threats(limit=300)]
            if not threats:
                return "🟢 No anomalies or correlated incidents are currently recorded."
            incidents = correlate_incidents(threats)
            resp = f"### 🧩 Correlated Security Incidents ({len(incidents)} total)\n\n"
            for inc in incidents[:5]:
                resp += (
                    f"- **{inc['incident_id']} [{inc['severity']}] {inc['title']}**\n"
                    f"  - Window: `{inc['start_time']}` → `{inc['end_time']}` ({inc['duration_str']})\n"
                    f"  - Basis: {inc['correlation_reason']}\n"
                )
            return resp

        # 3. System / Today's Summary
        if any(w in q_lower for w in ["summary", "today", "status", "overview", "latest"]):
            kpis = get_kpis()
            history = get_analyses_history(limit=5)
            recent_files = ", ".join([h["filename"] for h in history]) if history else "No batch uploads yet"
            anom_rate = round((kpis["total_anomalies"] / kpis["total_logs"]) * 100, 2) if kpis["total_logs"] > 0 else 0.0

            return f"""### 📊 LogSentrix System Summary ({datetime.now().strftime("%Y-%m-%d")})

- **Total Logs Processed (Batch Runs):** {kpis['total_logs']:,}
- **Anomalies Flagged:** {kpis['total_anomalies']} ({anom_rate}% of batch logs)
- **Open Unresolved Alerts:** {kpis['open_threats']}
- **Mean Risk Index:** `{kpis['avg_risk']}/100`
- **Mean Signal Strength:** `{kpis['avg_confidence']}%`
- **Recent Uploaded Batches:** *{recent_files}*

{"🔴 **Action Needed:** Open alerts remain in the Threat Detection queue." if kpis['open_threats'] > 0 else "🟢 **Status:** No unresolved open alerts."}
"""

        # 4. Show Critical / High Threats
        if any(w in q_lower for w in ["critical", "high threat", "show threat", "list threat"]):
            threats = [dict(t) for t in get_threats(limit=50)]
            critical_threats = [t for t in threats if t["severity"] in ("Critical", "High")]
            if not critical_threats:
                return "🟢 **No Critical or High severity threats found in the database.**"

            resp = "### 🚨 Recent Critical & High Severity Threats\n\n"
            for t in critical_threats[:5]:
                resp += f"- **[{t['severity']}] {t['threat_type']}** from `{t['ip_address']}` (`{t['timestamp']}`)\n"
                resp += f"  - Message: `{t['message']}`\n"
                resp += f"  - Evidence: {t.get('xai_explanations') or 'N/A'}\n\n"
            return resp

        # 5. Explainable AI & Model Logic
        if any(w in q_lower for w in ["why was this anomaly", "explain", "how does it detect", "isolation forest", "xai", "why detected"]):
            return """### 🧠 Explainable AI (XAI) & Detection Logic

LogSentrix AI uses an **unsupervised Isolation Forest** paired with **evidence extraction**:

1. **Feature Engineering (`FeatureExtractor`)**:
   - Extracts TF-IDF + TruncatedSVD (LSA) semantic components from log messages.
   - Computes HTTP status class indicators (`4xx`, `401/403`, `5xx`), structural character density, message length, lexical security/fault signal density, and normalized hour of day.
2. **Anomaly Scoring (`IsolationForest`)**:
   - Measures path depth to isolate each record; records with negative `decision_function` scores below the configured Settings threshold are flagged.
3. **Evidence & Hypotheses (`AnomalyDetector`)**:
   - Reports exact decision score, batch percentile rank, matched risk/TF-IDF tokens, status code, and source IP burst count—explicitly separating **Observed Evidence** from **Possible Causes (Hypotheses)**.
"""

        # 6. Domain Playbooks
        if "sql" in q_lower:
            return """### 🛡️ SQL Injection (SQLi) Investigation Playbook

- **Signals:** `UNION`, `SELECT`, `OR 1=1`, `'1'='1`, `--`, `information_schema`, often paired with HTTP `500` or `400`.
- **Recommended Checks:** Inspect WAF/reverse-proxy query strings, verify parameterized queries are used on the target endpoint, and audit DB query logs before blocking source IPs.
"""

        if any(w in q_lower for w in ["brute force", "failed login", "password", "auth"]):
            return """### 🛡️ Brute Force & Credential Stuffing Playbook

- **Signals:** Repeated `401 Unauthorized` responses, `Event ID 4625`, or SSH/PAM authentication failures from the same IP or distributed burst.
- **Recommended Checks:** Correlate failed logins against successful logins for the targeted user, verify MFA/account lockout thresholds, and distinguish user typos/expired tokens from automated attacks.
"""

        if any(w in q_lower for w in ["ddos", "dos", "timeout", "resource", "memory", "oom"]):
            return """### 🛡️ Resource Exhaustion & Timeout Playbook

- **Signals:** Spikes in `502`/`503`/`504`, `Database connection timeout`, `memory limit exceeded`, or Linux OOM killer messages.
- **Recommended Checks:** Inspect host CPU/RAM metrics, upstream database pool saturation, and per-IP request rates to separate traffic floods from backend failures.
"""

        return """### 🤖 LogSentrix Security Assistant (Offline)

Ask me about your actual analyzed logs or detection logic:
- *"Give today's summary"*
- *"Show correlated incidents"*
- *"Show critical threats"*
- *"Investigate 45.33.32.156"* (query any IP address in your alerts)
- *"Why was this anomaly detected?"*
"""


chatbot = SecurityChatbot()
