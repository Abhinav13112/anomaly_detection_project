import os
import streamlit as st
from src.database import add_threat, get_setting


def _in_streamlit_ctx() -> bool:
    try:
        from streamlit.runtime.scriptrunner import get_script_run_ctx
        return get_script_run_ctx() is not None and "authenticated" in st.session_state
    except Exception:
        return False


class AlertSystem:
    """Routes detected threats to SQLite persistence, simulated email log, and UI notifications."""

    def __init__(self):
        pass

    def trigger_sound_alert(self):
        """Triggers an HTML5 Web Audio API beep alert in the browser when enabled."""
        if not _in_streamlit_ctx():
            return
        sound_enabled = get_setting("sound_alerts_enabled", "True") == "True"
        if not sound_enabled:
            return

        beep_html = """
        <div style="display:none;">
            <script>
                try {
                    var context = new (window.AudioContext || window.webkitAudioContext)();
                    function playBeep(freq, delay, duration) {
                        setTimeout(function() {
                            var osc = context.createOscillator();
                            var gain = context.createGain();
                            osc.type = 'triangle';
                            osc.frequency.setValueAtTime(freq, context.currentTime);
                            gain.gain.setValueAtTime(0.1, context.currentTime);
                            gain.gain.exponentialRampToValueAtTime(0.001, context.currentTime + duration);
                            osc.connect(gain);
                            gain.connect(context.destination);
                            osc.start();
                            osc.stop(context.currentTime + duration);
                        }, delay);
                    }
                    playBeep(880, 0, 0.15);
                    playBeep(1200, 200, 0.25);
                } catch(e) {
                    console.error("Audio Context blocked or unsupported:", e);
                }
            </script>
        </div>
        """
        st.markdown(beep_html, unsafe_allow_html=True)

    def trigger_mock_email(self, threat):
        """Appends a simulated security alert email to logs/simulated_emails.log."""
        recipient = get_setting("email_alerts_recipient", "security@company.com")
        email_enabled = get_setting("email_alerts_enabled", "False") == "True"

        email_content = f"""
        ======================================================================
        [LOGSENTRIX AI ALERT - SIMULATED] SECURITY EXCEPTION DETECTED
        ======================================================================
        To: {recipient}
        Timestamp: {threat['timestamp']}
        Source IP: {threat['ip_address']}
        Severity: {threat['severity']}
        Threat Category: {threat['threat_type']}
        Signal Strength: {threat['confidence']}%

        Log Message:
        "{threat['message']}"

        Explainable AI Details:
        {threat.get('xai_explanations', 'N/A')}

        Suggested Remediation Action Plan:
        {threat['remediation']}
        ======================================================================
        """

        log_dir = "logs"
        os.makedirs(log_dir, exist_ok=True)
        mailbox_path = os.path.join(log_dir, "simulated_emails.log")
        with open(mailbox_path, "a", encoding="utf-8") as f:
            f.write(email_content + "\n")

        if email_enabled and _in_streamlit_ctx():
            st.toast(f"📧 Simulated alert logged for {recipient} ({threat['threat_type']})", icon="✉️")

    def generate_alerts(self, df, anomalies, analysis_id=None, save_to_db=True, detailed_threats=None):
        """Processes flagged anomalies, persists them to SQLite, and triggers notifications."""
        print("\n" + "=" * 70)
        print("[!] AI ANOMALY DETECTION ALERTS [!]")
        print("=" * 70)

        threats_details = []
        if detailed_threats is not None:
            threats_iter = list(detailed_threats)
        else:
            if df is None or df.empty:
                print("Status: Normal. No anomalies detected.")
                print("=" * 70 + "\n")
                return []
            work_df = df.copy()
            work_df["is_anomaly"] = list(anomalies)
            anomalous_logs = work_df[work_df["is_anomaly"]]
            if anomalous_logs.empty:
                print("Status: Normal. No anomalies detected.")
                print("=" * 70 + "\n")
                return []

            threats_iter = []
            for _, row in anomalous_logs.iterrows():
                status = int(row.get("status_code", 0) or 0)
                threats_iter.append({
                    "timestamp": str(row.get("timestamp", "")),
                    "ip_address": str(row.get("ip_address", "unknown")),
                    "status_code": status,
                    "message": str(row.get("message", "")),
                    "threat_type": row.get("threat_type", "Suspicious Client Activity" if status >= 400 else "Statistical Log Anomaly"),
                    "severity": row.get("severity", "High" if status in (401, 403, 500, 502, 503) else "Medium"),
                    "confidence": float(row.get("confidence", 75.0)),
                    "anomaly_score": float(row.get("anomaly_score", 0.0)),
                    "remediation": row.get("remediation", "✔ Inspect full log context around this timestamp.\n✔ Verify whether source activity is expected."),
                    "xai_explanations": row.get("xai_explanations") or f"Observed Evidence: Status code {status} flagged during pipeline execution.",
                })

        if not threats_iter:
            print("Status: Normal. No anomalies detected.")
            print("=" * 70 + "\n")
            return []

        in_ui = _in_streamlit_ctx()
        icon_map = {"Critical": "🚨", "High": "🔥", "Medium": "⚠️", "Low": "ℹ️"}

        for threat in threats_iter:
            print(
                f"[ALERT] {threat['timestamp']} | IP: {threat['ip_address']} | "
                f"Type: {threat['threat_type']} ({threat['severity']}) | Signal: {threat['confidence']}%"
            )

            if save_to_db:
                add_threat(
                    analysis_id=analysis_id,
                    timestamp=threat["timestamp"],
                    ip_address=threat["ip_address"],
                    status_code=int(threat.get("status_code", 0) or 0),
                    message=threat["message"],
                    threat_type=threat["threat_type"],
                    severity=threat["severity"],
                    confidence=float(threat["confidence"]),
                    remediation=threat["remediation"],
                    xai_explanations=threat.get("xai_explanations"),
                    anomaly_score=float(threat.get("anomaly_score", 0.0)),
                )

            self.trigger_mock_email(threat)

            if in_ui and len(threats_iter) <= 10:
                st.toast(
                    f"{icon_map.get(threat['severity'], '⚠️')} **{threat['threat_type']}** "
                    f"({threat['severity']}) from `{threat['ip_address']}`",
                    icon="🛡️",
                )

            threats_details.append(threat)

        if in_ui and len(threats_iter) > 10:
            st.toast(f"🛡️ {len(threats_details)} anomalies flagged and logged to Threat Center.", icon="🚨")

        if threats_details and in_ui:
            self.trigger_sound_alert()

        print("=" * 70)
        print(f"Summary: System generated {len(threats_details)} alerts.")
        print("=" * 70 + "\n")

        return threats_details
