import glob
import json
import os
import py_compile
import openpyxl

from src import database
from src.alert_system import AlertSystem
from src.anomaly_detector import AnomalyDetector
from src.chatbot import SecurityChatbot
from src.feature_extractor import FeatureExtractor
from src.incident_correlator import correlate_incidents
from src.log_parser import parse_log_file
from src.realtime_monitor import RealTimeMonitor
from src.report_generator import (
    generate_csv_report,
    generate_excel_report,
    generate_json_report,
    generate_pdf_report,
)


def test_incident_correlation_groups_related_and_keeps_unrelated_separate():
    events = [
        {"id": 1, "analysis_id": 1, "timestamp": "2026-12-07 10:00:00", "ip_address": "198.51.100.12", "threat_type": "Brute Force / Auth Failure", "severity": "High", "confidence": 85.0, "status": "Open", "remediation": "✔ Check auth logs"},
        {"id": 2, "analysis_id": 1, "timestamp": "2026-12-07 10:00:20", "ip_address": "198.51.100.12", "threat_type": "Brute Force / Auth Failure", "severity": "High", "confidence": 88.0, "status": "Open", "remediation": "✔ Check auth logs"},
        # Unrelated IP and different threat 2 hours later
        {"id": 3, "analysis_id": 1, "timestamp": "2026-12-07 12:30:00", "ip_address": "203.0.113.45", "threat_type": "SQL Injection Probe", "severity": "Critical", "confidence": 96.0, "status": "Open", "remediation": "✔ Inspect WAF"},
    ]
    incidents = correlate_incidents(events)
    assert len(incidents) == 2
    assert incidents[0]["severity"] == "Critical"
    assert incidents[0]["event_count"] == 1
    assert incidents[1]["event_count"] == 2
    assert correlate_incidents([]) == []


def test_end_to_end_db_reports_and_chatbot(tmp_path, monkeypatch):
    # Isolate SQLite DB in tmp_path so tests never alter production DB
    monkeypatch.setattr(database, "DATABASE_DIR", str(tmp_path))
    monkeypatch.setattr(database, "DATABASE_PATH", str(tmp_path / "test_logsentrix.db"))
    database.init_db()

    df, report = parse_log_file("data/samples/sample_apache_access.log")
    ext = FeatureExtractor("models")
    ext.load()
    det = AnomalyDetector("models")
    det.load()

    feats = ext.transform(df)
    anomalies = det.detect(feats, threshold=0.08)
    detailed = det.analyze_threats(df, anomalies, feats, extractor=ext, threshold=0.08)
    assert len(detailed) > 0

    run_id = database.add_analysis_run(
        filename="sample_apache_access.log",
        total_logs=len(df),
        anomalies_count=len(detailed),
        accuracy=85.0,
        risk_score=70.0,
        processing_ms=12.5,
        source_format=report.detected_format,
        skipped_rows=report.skipped_rows,
    )

    alerter = AlertSystem()
    saved = alerter.generate_alerts(df, anomalies, analysis_id=run_id, save_to_db=True, detailed_threats=detailed)
    assert len(saved) == len(detailed)

    kpis = database.get_kpis(analysis_id=run_id)
    assert kpis["total_logs"] == len(df)
    assert kpis["total_anomalies"] == len(detailed)
    assert kpis["open_threats"] == len(detailed)

    threats_db = [dict(r) for r in database.get_threats(analysis_id=run_id)]
    assert all(t["xai_explanations"] for t in threats_db)

    # Update status and check KPIs
    first_id = threats_db[0]["id"]
    assert database.update_threat_status(first_id, "Resolved", "admin")
    assert database.get_kpis(analysis_id=run_id)["open_threats"] == len(detailed) - 1

    # Generate all 4 reports (including XML special chars in SQLi log lines!)
    incidents = correlate_incidents(threats_db)
    pdf_p = generate_pdf_report(kpis, threats_db, str(tmp_path / "r.pdf"), incidents=incidents, scope_label="Test Run")
    xlsx_p = generate_excel_report(kpis, threats_db, str(tmp_path / "r.xlsx"), incidents=incidents, scope_label="Test Run")
    csv_p = generate_csv_report(threats_db, str(tmp_path / "r.csv"))
    json_p = generate_json_report(threats_db, str(tmp_path / "r.json"), summary_stats=kpis, incidents=incidents, scope_label="Test Run")

    assert os.path.getsize(pdf_p) > 500
    wb = openpyxl.load_workbook(xlsx_p)
    assert set(wb.sheetnames) == {"Executive Summary", "Correlated Incidents", "Security Alerts", "Remediation Guide"}
    assert os.path.getsize(csv_p) > 100
    parsed_json = json.loads(open(json_p, encoding="utf-8").read())
    assert "limitations" in parsed_json and len(parsed_json["threats"]) == len(detailed)

    # Chatbot offline query check
    bot = SecurityChatbot()
    assert "LogSentrix System Summary" in bot.get_response("Give today's summary")
    assert "203.0.113.45" in bot.get_response("Investigate 203.0.113.45")


def test_realtime_monitor_single_entry():
    mon = RealTimeMonitor("models")
    assert mon.model_loaded is True
    entry = {
        "timestamp": "2026-12-07 10:15:00",
        "ip_address": "203.0.113.45",
        "status_code": 500,
        "message": "GET /admin?q=UNION SELECT * FROM users HTTP/1.1",
        "raw_log": "raw",
    }
    is_anom, details = mon.process_and_evaluate(entry)
    assert is_anom is True
    assert len(details) == 1
    assert "SQL Injection" in details[0]["threat_type"]


def test_all_python_files_compile():
    py_files = glob.glob("*.py") + glob.glob("src/*.py") + glob.glob("pages/*.py")
    assert len(py_files) >= 15
    for path in py_files:
        py_compile.compile(path, doraise=True)
