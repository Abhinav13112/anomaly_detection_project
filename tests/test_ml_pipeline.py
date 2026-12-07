import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

from src.anomaly_detector import AnomalyDetector
from src.feature_extractor import FeatureExtractor
from src.log_parser import parse_log_file
from src.pre import LogPreprocessor


def test_empty_input_safety():
    ext = FeatureExtractor("models")
    ext.load()
    det = AnomalyDetector("models")
    det.load()

    empty_df = pd.DataFrame(columns=["timestamp", "ip_address", "status_code", "message", "hour", "day_of_week"])
    feats = ext.transform(empty_df)
    assert feats.shape[0] == 0
    anomalies = det.detect(feats, threshold=0.08)
    assert len(anomalies) == 0
    threats = det.analyze_threats(empty_df, anomalies, feats, extractor=ext, threshold=0.08)
    assert threats == []


def test_threshold_monotonicity_and_explanations():
    df, _ = parse_log_file("data/samples/sample_apache_access.log")
    ext = FeatureExtractor("models")
    ext.load()
    det = AnomalyDetector("models")
    det.load()

    feats = ext.transform(df)
    c_low = int(det.detect(feats, threshold=0.04).sum())
    c_mid = int(det.detect(feats, threshold=0.08).sum())
    c_high = int(det.detect(feats, threshold=0.15).sum())
    assert c_low <= c_mid <= c_high
    assert c_mid >= 4  # SQLi, Brute Force, Unauthorized, Timeout in sample file

    anomalies = det.detect(feats, threshold=0.08)
    threats = det.analyze_threats(df, anomalies, feats, extractor=ext, threshold=0.08)
    assert len(threats) == c_mid
    for t in threats:
        assert "Observed Evidence:" in t["xai_explanations"]
        assert "Hypothesis (unconfirmed):" in t["xai_explanations"]
        assert 55.0 <= t["confidence"] <= 99.0


def test_unseen_multiformat_evaluation():
    unseen_normal = [
        ("172.16.0.10", 200, "GET /api/v2/orders HTTP/1.1"),
        ("172.16.0.14", 200, "GET /static/app.js HTTP/1.1"),
        ("172.16.0.20", 201, "POST /api/v2/comments HTTP/1.1"),
        ("172.16.0.31", 200, "Healthcheck endpoint OK"),
        ("172.16.0.45", 304, "GET /logo.png HTTP/1.1"),
        ("172.16.0.52", 200, "User session refreshed successfully"),
        ("172.16.0.60", 200, "Report exported to CSV"),
        ("172.16.0.71", 0, "systemd[1]: Finished Daily apt download activities"),
    ]
    unseen_anom = [
        ("45.33.32.156", 500, "GET /products?cat=1 UNION SELECT table_name FROM information_schema.tables-- HTTP/1.1"),
        ("45.33.32.156", 500, "POST /auth?user=admin' OR '1'='1 HTTP/1.1"),
        ("91.189.91.15", 401, "sshd[9011]: Failed password for invalid user deploy from 91.189.91.15 port 44120"),
        ("91.189.91.15", 401, "POST /oauth/token HTTP/1.1 - authentication failed bad credentials"),
        ("185.220.101.4", 403, "GET /.env HTTP/1.1 - forbidden access denied"),
        ("185.220.101.4", 0, "sudo[3201]: web : command not allowed ; USER=root ; COMMAND=/bin/bash"),
        ("104.21.45.9", 503, "GET /checkout HTTP/1.1 - upstream service unavailable timeout"),
        ("104.21.45.9", 504, "nginx worker: gateway timeout exceeded waiting for backend pool"),
        ("198.51.100.77", 0, "kernel: Out of memory: Killed process 2911 (python) memory limit exceeded"),
        ("198.51.100.77", 400, "POST /webhook HTTP/1.1 - malformed JSON payload rejected"),
    ]
    base_ts = pd.Timestamp("2026-12-01 09:00:00")
    rows = []
    for i in range(90):
        ip, st, msg = unseen_normal[i % len(unseen_normal)]
        rows.append({"timestamp": base_ts + pd.Timedelta(seconds=i * 15), "ip_address": ip, "status_code": st, "message": msg, "label": 0})
    for i in range(10):
        ip, st, msg = unseen_anom[i % len(unseen_anom)]
        rows.append({"timestamp": base_ts + pd.Timedelta(seconds=(90 + i) * 15), "ip_address": ip, "status_code": st, "message": msg, "label": 1})

    df = LogPreprocessor.preprocess_records(pd.DataFrame(rows))
    y_true = df["label"].values

    ext = FeatureExtractor("models")
    ext.load()
    det = AnomalyDetector("models")
    det.load()

    preds = det.detect(ext.transform(df), threshold=0.08).astype(int)
    assert precision_score(y_true, preds) >= 0.90
    assert recall_score(y_true, preds) >= 0.85
    assert f1_score(y_true, preds) >= 0.88
