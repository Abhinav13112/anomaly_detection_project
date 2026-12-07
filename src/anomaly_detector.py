import json
import os
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


class AnomalyDetector:
    """Isolation Forest anomaly detector with threshold calibration and evidence-based XAI."""

    def __init__(self, contamination=0.08, random_state=42, models_dir="models"):
        self.contamination = contamination
        self.random_state = random_state
        self.models_dir = models_dir
        self.model = IsolationForest(
            contamination=self.contamination,
            n_estimators=200,
            random_state=self.random_state,
        )
        self.score_quantiles: dict[str, float] = {}

    def fit(self, features):
        """Fits the Isolation Forest model on training features and records score quantiles."""
        if len(features) == 0:
            raise ValueError("Cannot fit AnomalyDetector on empty feature matrix.")
        print("Training Isolation Forest model...")
        self.model.fit(features)
        train_scores = self.model.decision_function(features)
        self.score_quantiles = {
            f"{q:.2f}": float(np.quantile(train_scores, q))
            for q in np.arange(0.01, 0.21, 0.01)
        }

    def get_score_cutoff(self, threshold: float | None = None) -> float:
        """Maps a contamination threshold (0.01-0.20) to an Isolation Forest decision_function cutoff."""
        if threshold is None:
            return 0.0
        t_clamped = min(max(float(threshold), 0.01), 0.20)
        key = f"{t_clamped:.2f}"
        if key in self.score_quantiles:
            return self.score_quantiles[key]
        # Fallback monotonic offset around trained 0.0 cutoff
        return (t_clamped - float(self.contamination)) * 0.5

    def detect(self, features, threshold: float | None = None):
        """Runs anomaly detection inference, handling empty inputs safely."""
        if features is None or len(features) == 0:
            return np.array([], dtype=bool)

        print("Running anomaly detection model inference...")
        if threshold is None:
            predictions = self.model.predict(features)
            anomalies = predictions == -1
        else:
            scores = self.model.decision_function(features)
            cutoff = self.get_score_cutoff(threshold)
            anomalies = scores < cutoff

        print(f"Anomaly detection complete. Flagged {int(np.sum(anomalies))} anomalies.")
        return anomalies

    def save(self):
        """Saves the Isolation Forest model and calibration metadata to disk."""
        os.makedirs(self.models_dir, exist_ok=True)
        model_path = os.path.join(self.models_dir, "model.pkl")
        with open(model_path, "wb") as f:
            pickle.dump(self.model, f)

        meta_path = os.path.join(self.models_dir, "model_meta.json")
        with open(meta_path, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "contamination": self.contamination,
                    "n_estimators": getattr(self.model, "n_estimators", 100),
                    "score_quantiles": self.score_quantiles,
                },
                f,
                indent=2,
            )
        print(f"Anomaly detector model saved to {self.models_dir}/")

    def load(self):
        """Loads the Isolation Forest model and optional calibration metadata from disk."""
        model_path = os.path.join(self.models_dir, "model.pkl")
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Fitted model file not found at {model_path}. Please run training first."
            )
        with open(model_path, "rb") as f:
            self.model = pickle.load(f)

        meta_path = os.path.join(self.models_dir, "model_meta.json")
        if os.path.exists(meta_path):
            with open(meta_path, "r", encoding="utf-8") as f:
                meta = json.load(f)
            self.score_quantiles = meta.get("score_quantiles", {})
            self.contamination = meta.get("contamination", self.contamination)
        else:
            self.score_quantiles = {}

        print(f"Anomaly detector model loaded from {self.models_dir}/")

    def analyze_threats(self, df, anomalies, features, extractor=None, threshold=None):
        """
        Produces evidence-grounded threat intelligence, severity, signal strength,
        hypotheses, and qualified remediation steps for every flagged anomaly.
        """
        if df is None or df.empty or features is None or len(features) == 0:
            return []

        anomalies_arr = np.asarray(anomalies, dtype=bool)
        if not np.any(anomalies_arr):
            return []

        decision_scores = self.model.decision_function(features)
        cutoff = self.get_score_cutoff(threshold)
        total_rows = len(df)

        # Batch-level context per IP (factual counts from current log batch)
        ip_counts = df["ip_address"].astype(str).value_counts().to_dict()
        err_mask = pd.to_numeric(df["status_code"], errors="coerce").fillna(0) >= 400
        ip_err_counts = df.loc[err_mask, "ip_address"].astype(str).value_counts().to_dict()

        results = []
        for idx, is_anomaly in enumerate(anomalies_arr):
            if not is_anomaly:
                continue

            row = df.iloc[idx]
            ip = str(row.get("ip_address", "unknown"))
            status = int(pd.to_numeric(row.get("status_code", 0), errors="coerce") or 0)
            msg = str(row.get("message", ""))
            msg_lower = msg.lower()
            score = float(decision_scores[idx])

            # Relative anomaly rank inside this batch
            more_extreme = int(np.sum(decision_scores <= score))
            rank_pct = max(1, round((more_extreme / max(total_rows, 1)) * 100))

            # Signal strength (monotonic mapping from margin below cutoff into 55.0 - 99.0%)
            margin = max(0.0, cutoff - score)
            signal_strength = round(min(99.0, 62.0 + margin * 260.0), 2)

            # Extract feature signals if FeatureExtractor was provided
            signals = extractor.get_row_signals(msg, status) if extractor else {}
            risk_terms = signals.get("matched_risk_terms", [])
            tfidf_terms = signals.get("top_tfidf_terms", [])

            ip_total = ip_counts.get(ip, 1)
            ip_errors = ip_err_counts.get(ip, 0)

            observed_evidence = [
                f"Isolation Forest decision score {score:.4f} (below cutoff {cutoff:.4f}; top {rank_pct}% most unusual in batch)"
            ]
            if status > 0:
                observed_evidence.append(f"Status code {status}")
            if ip != "unknown" and ip_total > 1:
                observed_evidence.append(
                    f"Source '{ip}' appeared {ip_total} times in batch ({ip_errors} error events)"
                )
            if risk_terms:
                observed_evidence.append(f"Risk/fault tokens: {', '.join(risk_terms[:5])}")
            elif tfidf_terms:
                observed_evidence.append(f"Key message tokens: {', '.join(tfidf_terms[:4])}")

            # Pattern classification + Hypothesis + Qualified Remediation
            sqli_keywords = [
                "union", "select", "or 1=1", "'1'='1", "--", "information_schema",
                "drop table", "insert into", "exec(", "varchar",
            ]
            if any(kw in msg_lower for kw in sqli_keywords) or (status == 500 and "query=" in msg_lower):
                threat_type = "SQL Injection Probe"
                severity = "Critical"
                hypothesis = (
                    "Hypothesis (unconfirmed): Request parameters contain SQL syntax patterns "
                    "consistent with an automated SQL injection probe."
                )
                remediation = [
                    "Inspect full HTTP request parameters and WAF logs for this timestamp.",
                    "Verify the target endpoint uses parameterized queries / prepared statements.",
                    "Check database audit logs for unexpected queries or schema access from this period.",
                    "Consider temporary rate-limiting or blocking the source IP after manual verification.",
                ]
            elif (
                ("failed" in msg_lower and any(k in msg_lower for k in ("login", "password", "auth", "log on", "credentials")))
                or "invalid user" in msg_lower
                or "4625" in msg_lower
                or status == 401
            ):
                threat_type = "Brute Force / Auth Failure"
                severity = "Critical" if ip_errors >= 5 or ip_total >= 8 else "High"
                hypothesis = (
                    "Hypothesis (unconfirmed): Repeated or anomalous authentication failures suggest "
                    "possible credential stuffing, brute-force guessing, or misconfigured client credentials."
                )
                remediation = [
                    f"Review all authentication attempts originating from '{ip}' around {row['timestamp']}.",
                    "Confirm whether legitimate users or service accounts are experiencing expired credentials.",
                    "Verify account lockout thresholds, MFA enforcement, and login rate limiting are active.",
                    "Block or throttle the source IP at the edge/firewall only if unauthorized activity is confirmed.",
                ]
            elif (
                any(k in msg_lower for k in ("unauthorized", "forbidden", "not allowed", "/etc/shadow", "/etc/passwd", "audit log was cleared", "1102", "/.env"))
                or status == 403
            ):
                threat_type = (
                    "Privilege Escalation / Sensitive Access"
                    if any(k in msg_lower for k in ("root", "admin", "shadow", "passwd", "1102", "sudo", "/.env"))
                    else "Unauthorized Access Attempt"
                )
                severity = "Critical" if "Privilege Escalation" in threat_type else "High"
                hypothesis = (
                    "Hypothesis (unconfirmed): Access denial or privileged command/file reference "
                    "may indicate unauthorized probing or attempted privilege escalation."
                )
                remediation = [
                    f"Audit session history, sudo/admin logs, and IAM permissions associated with '{ip}'.",
                    "Verify sensitive endpoints and configuration files (.env, /etc/shadow) are inaccessible.",
                    "Check whether any successful 2xx responses preceded or followed this denied event.",
                ]
            elif (
                status in (502, 503, 504)
                or any(k in msg_lower for k in ("timeout", "limit exceeded", "out of memory", "killed process", "unavailable"))
            ):
                threat_type = "Resource Exhaustion / Service Timeout"
                severity = "Critical" if "out of memory" in msg_lower or "killed process" in msg_lower else "High"
                hypothesis = (
                    "Hypothesis (unconfirmed): Service unavailability or OOM/timeout signals may result "
                    "from traffic spikes, backend dependency failure, or resource leaks."
                )
                remediation = [
                    "Inspect host CPU, memory, and connection pool metrics around the event timestamp.",
                    "Check upstream service health and database query latency logs.",
                    "Review request volume from top source IPs to rule out traffic flooding.",
                ]
            elif status == 400 or any(k in msg_lower for k in ("invalid payload", "malformed")):
                threat_type = "Malformed Payload / Client Error"
                severity = "Medium"
                hypothesis = (
                    "Hypothesis (unconfirmed): Rejected request payload may indicate client integration bugs, "
                    "fuzzing, or malformed automated scans."
                )
                remediation = [
                    "Inspect request schema validation logs for the failing endpoint.",
                    "Check whether multiple malformed requests originate from the same IP or user agent.",
                ]
            elif status >= 500:
                threat_type = "Internal Server Fault"
                severity = "High"
                hypothesis = (
                    "Hypothesis (unconfirmed): HTTP 5xx response indicates an unhandled server exception "
                    "or downstream failure triggered by this request."
                )
                remediation = [
                    "Correlate timestamp with application stack traces and server error logs.",
                    "Check recent deployments or configuration changes on the affected service.",
                ]
            else:
                threat_type = "Statistical Log Anomaly"
                severity = "Medium" if margin > 0.04 or status >= 400 else "Low"
                hypothesis = (
                    "Hypothesis (unconfirmed): Record differs statistically from the trained log baseline "
                    "(unusual token profile, syntax density, status code, or timing); requires analyst context."
                )
                remediation = [
                    f"Inspect raw context around {row['timestamp']} for host/IP '{ip}'.",
                    "Verify whether this reflects a new benign application event or an emerging issue.",
                ]

            explanation_text = (
                "Observed Evidence: " + "; ".join(observed_evidence) + ". "
                + hypothesis
            )

            ts_str = (
                row["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
                if isinstance(row["timestamp"], pd.Timestamp)
                else str(row["timestamp"])
            )

            results.append({
                "timestamp": ts_str,
                "ip_address": ip,
                "status_code": status,
                "message": msg,
                "threat_type": threat_type,
                "severity": severity,
                "confidence": signal_strength,
                "anomaly_score": round(score, 4),
                "remediation": "\n".join([f"✔ {step}" for step in remediation]),
                "xai_explanations": explanation_text,
            })

        return results
