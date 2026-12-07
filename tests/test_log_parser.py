import os
import pandas as pd
import pytest

from src.log_parser import LogParseError, parse_log_file
from src.pre import LogPreprocessor


def test_parse_valid_csv_with_aliases(tmp_path):
    csv_file = tmp_path / "aliased.csv"
    csv_file.write_text(
        "time,src_ip,http_status,msg\n"
        "2026-12-07 10:00:00,192.168.1.5,200,Page rendered\n"
        "2026-12-07 10:01:00,203.0.113.10,401,Multiple failed login attempts\n",
        encoding="utf-8",
    )
    df, report = parse_log_file(str(csv_file))
    assert report.detected_format == "Structured CSV"
    assert report.parsed_rows == 2
    assert list(df.columns[:4]) == ["timestamp", "ip_address", "status_code", "message"]
    assert df.loc[1, "status_code"] == 401


def test_parse_apache_log_file():
    df, report = parse_log_file("data/samples/sample_apache_access.log")
    assert report.detected_format == "Apache/Nginx Access Log"
    assert report.parsed_rows == 14
    assert report.skipped_rows == 0
    assert (df["status_code"] == 500).sum() == 2


def test_parse_linux_syslog_file():
    df, report = parse_log_file("data/samples/sample_linux_syslog.log")
    assert report.detected_format == "Linux Syslog"
    assert report.parsed_rows == 8
    assert "91.189.91.15" in set(df["ip_address"])


def test_parse_pipe_and_jsonl(tmp_path):
    pipe_file = tmp_path / "events.txt"
    pipe_file.write_text(
        "2026-12-07 11:00:00 | 192.168.1.10 | Status 200 | Security Event ID 4624: Account logged on\n"
        "2026-12-07 11:00:10 | 198.51.100.5 | Status 403 | Security Event ID 1102: The audit log was cleared\n",
        encoding="utf-8",
    )
    df_pipe, rep_pipe = parse_log_file(str(pipe_file))
    assert rep_pipe.detected_format == "Pipe-Delimited Event Log"
    assert rep_pipe.parsed_rows == 2

    jsonl_file = tmp_path / "events.jsonl"
    jsonl_file.write_text(
        '{"timestamp": "2026-12-07T12:00:00", "ip": "192.168.1.20", "status": 200, "message": "OK"}\n'
        '{"timestamp": "2026-12-07T12:01:00", "ip": "203.0.113.9", "status": 503, "message": "Database connection timeout"}\n',
        encoding="utf-8",
    )
    df_json, rep_json = parse_log_file(str(jsonl_file))
    assert rep_json.detected_format == "JSON / JSONL Logs"
    assert len(df_json) == 2


def test_malformed_and_invalid_inputs(tmp_path):
    empty_file = tmp_path / "empty.csv"
    empty_file.write_bytes(b"")
    with pytest.raises(LogParseError, match="empty"):
        parse_log_file(str(empty_file))

    binary_file = tmp_path / "bad.log"
    binary_file.write_bytes(b"\x00\x01\x02\x03binary")
    with pytest.raises(LogParseError, match="binary"):
        parse_log_file(str(binary_file))

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text("col_a,col_b\n1,2\n", encoding="utf-8")
    with pytest.raises(LogParseError, match="Missing required column"):
        parse_log_file(str(bad_csv))

    malformed_csv = tmp_path / "malformed.csv"
    malformed_csv.write_text(
        "timestamp,ip_address,status_code,message\n"
        "not-a-date,,abc,Valid message here\n"
        "2026-12-07 10:00:00,192.168.1.2,200,\n",
        encoding="utf-8",
    )
    df_m, rep_m = parse_log_file(str(malformed_csv))
    assert rep_m.parsed_rows == 1
    assert rep_m.malformed_timestamps == 1
    assert rep_m.missing_ips == 1
    assert rep_m.missing_status_codes == 1
    assert df_m.loc[0, "ip_address"] == "unknown"
    assert df_m.loc[0, "status_code"] == 0


def test_large_batch_preprocessing(tmp_path):
    big_csv = tmp_path / "large.csv"
    lines = ["timestamp,ip_address,status_code,message"]
    for i in range(2500):
        lines.append(f"2026-12-07 10:{i % 60:02d}:00,192.168.1.{(i % 50) + 1},200,GET /index.html HTTP/1.1")
    big_csv.write_text("\n".join(lines), encoding="utf-8")
    pre = LogPreprocessor(str(big_csv))
    df = pre.load_and_preprocess()
    assert len(df) == 2500
    assert pre.last_report is not None
    assert pre.last_report.parsed_rows == 2500
