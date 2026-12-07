import csv
import os
import random
from datetime import datetime, timedelta


class LogCollector:
    """Generates realistic synthetic system logs for training baselines and CLI demos."""

    def __init__(self, output_file="data/logs.csv"):
        self.output_file = output_file
        out_dir = os.path.dirname(self.output_file)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

    def generate_synthetic_logs(self, num_logs=1000, anomaly_ratio=0.08, seed=42):
        """Generates diverse multi-format synthetic logs and saves them to CSV."""
        rng = random.Random(seed)
        print(f"Generating {num_logs} logs to {self.output_file}...")

        normal_templates = [
            (200, "User logged in successfully"),
            (200, "Page rendered"),
            (200, "Data fetched from DB"),
            (201, "User updated profile"),
            (200, "Image uploaded"),
            (302, "Page rendered"),
            (200, "GET /index.html HTTP/1.1"),
            (200, "GET /assets/css/style.css HTTP/1.1"),
            (200, "POST /api/v1/login HTTP/1.1"),
            (200, "GET /dashboard HTTP/1.1"),
            (200, "GET /api/v2/users/profile HTTP/1.1"),
            (200, "GET /products HTTP/1.1"),
            (304, "GET /favicon.ico HTTP/1.1"),
            (404, "GET /missing-asset.png HTTP/1.1"),
            (200, "Security Event ID 4624: Account logged on successfully"),
            (200, "System Event ID 7036: The Windows Installer service entered the running state"),
            (0, "systemd[1]: Started User Manager for UID 1000"),
            (0, "cron[845]: (root) CMD (/usr/local/bin/sys-cleanup.sh)"),
            (0, "systemd[1]: Finished Daily log rotation"),
            (0, "sshd[1243]: Accepted publickey for deploy from 192.168.1.10 port 49552"),
        ]

        anomaly_templates = [
            (401, "Multiple failed login attempts"),
            (503, "Database connection timeout"),
            (403, "Unauthorized access attempt"),
            (500, "Memory limit exceeded"),
            (400, "Invalid payload format"),
            (500, "GET /admin/db?query=UNION%20SELECT%20username,%20password%20FROM%20users HTTP/1.1"),
            (500, "GET /api/v1/query?id=1%20OR%201=1 HTTP/1.1"),
            (401, "POST /login HTTP/1.1 - Multiple failed login attempts"),
            (403, "GET /etc/passwd HTTP/1.1 - Unauthorized access attempt"),
            (403, "POST /api/v2/admin/roles HTTP/1.1 - HTTP 403 Forbidden"),
            (503, "POST /payment HTTP/1.1 - Database connection timeout"),
            (401, "Security Event ID 4625: An account failed to log on (failed login)"),
            (403, "Security Event ID 1102: The audit log was cleared"),
            (0, "sshd[1245]: PAM 2 more authentication failures; user=root"),
            (0, "sudo[1540]: viewer : USER=root ; COMMAND=/usr/bin/cat /etc/shadow"),
            (0, "kernel: Out of memory: Killed process 8443 (mysqld) memory limit exceeded"),
        ]

        normal_ips = [f"192.168.{rng.randint(1, 3)}.{rng.randint(10, 120)}" for _ in range(25)]
        external_ips = [
            "203.0.113.45", "198.51.100.12", "198.51.100.99",
            "192.0.2.77", "45.33.32.156", "91.189.91.15", "185.220.101.4",
        ]

        start_time = datetime.now() - timedelta(days=1)

        with open(self.output_file, mode="w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["timestamp", "ip_address", "status_code", "message"])

            for _ in range(num_logs):
                start_time += timedelta(seconds=rng.randint(5, 45))
                is_anomaly = rng.random() < anomaly_ratio

                if is_anomaly:
                    status, msg = rng.choice(anomaly_templates)
                    ip_addr = rng.choice(external_ips)
                else:
                    status, msg = rng.choice(normal_templates)
                    ip_addr = rng.choice(normal_ips)

                writer.writerow([
                    start_time.strftime("%Y-%m-%d %H:%M:%S"),
                    ip_addr,
                    status,
                    msg,
                ])

        print("Log generation complete.")


if __name__ == "__main__":
    collector = LogCollector()
    collector.generate_synthetic_logs()
