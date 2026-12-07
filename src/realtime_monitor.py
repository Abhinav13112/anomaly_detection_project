import random
import pandas as pd
from datetime import datetime
from src.pre import LogPreprocessor
from src.feature_extractor import FeatureExtractor
from src.anomaly_detector import AnomalyDetector
from src.database import get_setting


class RealTimeMonitor:
    """Simulated real-time multi-source log generator and ML evaluator."""

    def __init__(self, models_dir="models"):
        self.models_dir = models_dir
        self.extractor = FeatureExtractor(models_dir=models_dir)
        self.detector = AnomalyDetector(models_dir=models_dir)

        try:
            self.extractor.load()
            self.detector.load()
            self.model_loaded = True
        except FileNotFoundError:
            self.model_loaded = False

    def generate_raw_log_entry(self, log_type="Apache Logs", anomaly_rate=0.08):
        """Generates a realistic simulated log entry for live stream demonstration."""
        is_anomaly = random.random() < anomaly_rate
        ip_addr = (
            f"192.168.1.{random.randint(10, 100)}"
            if not is_anomaly
            else random.choice(["203.0.113.45", "198.51.100.12", "185.220.101.4", "91.189.91.15"])
        )
        now = datetime.now()

        normal_pool = {
            "Apache Logs": [
                (200, "GET /index.html HTTP/1.1"),
                (200, "GET /assets/css/style.css HTTP/1.1"),
                (200, "POST /api/v1/login HTTP/1.1"),
                (200, "GET /dashboard HTTP/1.1"),
                (304, "GET /favicon.ico HTTP/1.1"),
            ],
            "Nginx Logs": [
                (200, "GET /api/v2/users/profile HTTP/1.1"),
                (200, "GET /static/logo.png HTTP/1.1"),
                (201, "POST /api/v2/posts HTTP/1.1"),
                (200, "GET /about HTTP/1.1"),
                (200, "GET /products HTTP/1.1"),
            ],
            "Windows Event Logs": [
                (200, "Security Event ID 4624: Account logged on successfully"),
                (200, "System Event ID 7036: The Windows Installer service entered the running state"),
                (200, "Security Event ID 4672: Special privileges assigned to new logon"),
                (200, "System Event ID 7040: The start type of the IPsec service was changed"),
                (200, "Security Event ID 5058: Key file operation completed"),
            ],
            "Linux Syslogs": [
                (0, "systemd[1]: Started User Manager for UID 1000"),
                (0, "sshd[1243]: Accepted publickey for deploy from 192.168.1.10 port 49552"),
                (0, "kernel: [ 2341.21] usb 1-1.2: New USB device found, idVendor=046d, idProduct=c52b"),
                (0, "cron[845]: (root) CMD ( /usr/local/bin/sys-cleanup.sh )"),
                (0, "systemd[1]: Finished Daily log rotation"),
            ],
        }

        anomaly_pool = {
            "Apache Logs": [
                (500, "GET /admin/db?query=UNION%20SELECT%20username,%20password%20FROM%20users HTTP/1.1"),
                (401, "POST /login HTTP/1.1 - Multiple failed login attempts"),
                (403, "GET /etc/passwd HTTP/1.1 - Unauthorized access attempt"),
                (400, "POST /api/upload HTTP/1.1 - Invalid payload format"),
                (500, "GET /api/v1/query?id=1%20OR%201=1 HTTP/1.1"),
            ],
            "Nginx Logs": [
                (403, "GET /config.json HTTP/1.1 - Unauthorized access attempt"),
                (403, "POST /api/v2/admin/roles HTTP/1.1 - HTTP 403 Forbidden"),
                (503, "POST /payment HTTP/1.1 - Database connection timeout"),
                (504, "GET /checkout HTTP/1.1 - Gateway timeout exceeded"),
                (500, "POST /search?q=1' OR '1'='1 HTTP/1.1"),
            ],
            "Windows Event Logs": [
                (401, "Security Event ID 4625: An account failed to log on (failed login)"),
                (403, "Security Event ID 4697: A service was installed in the system (unauthorized root service)"),
                (403, "Security Event ID 4728: A member was added to a security-enabled global group"),
                (403, "Security Event ID 1102: The audit log was cleared"),
                (500, "Application Event ID 1000: Memory limit exceeded in worker process"),
            ],
            "Linux Syslogs": [
                (0, "sshd[1245]: PAM 2 more authentication failures; rhost=198.51.100.12 user=root"),
                (0, "sudo[1540]: viewer : command not allowed ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"),
                (0, "sshd[1555]: Failed password for invalid user admin from 91.189.91.15 port 55621"),
                (0, "kernel: [ 5510.12] Out of memory: Killed process 8443 (mysqld) memory limit exceeded"),
                (0, "systemd-logind[412]: Session 45 logged out - memory limit exceeded"),
            ],
        }

        status, msg = random.choice(anomaly_pool[log_type] if is_anomaly else normal_pool[log_type])

        if log_type == "Apache Logs":
            raw_log_str = f'{ip_addr} - - [{now.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{msg}" {status} {random.randint(100, 5000)}'
        elif log_type == "Nginx Logs":
            raw_log_str = f'{ip_addr} - - [{now.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{msg}" {status} {random.randint(100, 5000)} "-" "-"'
        elif log_type == "Windows Event Logs":
            raw_log_str = f'{now.strftime("%Y-%m-%d %H:%M:%S")} | {ip_addr} | Status {status} | {msg}'
        else:
            raw_log_str = f'{now.strftime("%b %d %H:%M:%S")} server {msg}'

        return {
            "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": ip_addr,
            "status_code": status,
            "message": msg,
            "raw_log": raw_log_str,
        }

    def process_and_evaluate(self, log_entry):
        """Runs a single log entry through the fitted ML pipeline using active threshold setting."""
        if not self.model_loaded:
            raise RuntimeError(
                "Pre-trained ML models not found in 'models/'. Run 'python train.py' first."
            )

        df = LogPreprocessor.preprocess_records(pd.DataFrame([log_entry]))
        threshold = float(get_setting("detection_threshold", "0.08"))

        features = self.extractor.transform(df)
        anomalies = self.detector.detect(features, threshold=threshold)
        is_anomaly = bool(anomalies[0])

        threat_analysis = []
        if is_anomaly:
            threat_analysis = self.detector.analyze_threats(
                df, anomalies, features, extractor=self.extractor, threshold=threshold
            )

        return is_anomaly, threat_analysis
