"""Multi-format log parser and validator for LogSentrix AI.

Supports structured CSV, JSON/JSONL, Apache/Nginx access logs, Linux syslogs,
pipe-delimited event logs, and generic plaintext log lines, normalizing all
valid entries into a consistent DataFrame schema with parse diagnostics.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pandas as pd

REQUIRED_CANONICAL_COLUMNS = ["timestamp", "ip_address", "status_code", "message"]

COLUMN_ALIASES = {
    "timestamp": ["timestamp", "time", "datetime", "date", "ts", "created_at", "@timestamp"],
    "ip_address": ["ip_address", "ip", "src_ip", "source_ip", "client_ip", "remote_addr", "host"],
    "status_code": ["status_code", "status", "code", "http_status", "response_code", "level_code"],
    "message": ["message", "msg", "log", "event", "description", "details", "request", "raw_log"],
}

# Apache/Nginx Common & Combined log format:
# 192.168.1.10 - - [30/Jun/2026:19:52:22 +0000] "GET /index.html HTTP/1.1" 200 1024 ...
APACHE_NGINX_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<msg>[^"]*)"\s+(?P<status>\d{3})(?:\s+\S+)?'
)

# Pipe-delimited format (e.g. Windows Event export / LiveMonitor):
# 2026-06-30 19:52:22 | 192.168.1.10 | Status 200 | Security Event ID 4624: ...
PIPE_EVENT_RE = re.compile(
    r'^(?P<ts>[^|]+?)\s*\|\s*(?P<ip>[^|]+?)\s*\|\s*(?:Status\s*)?(?P<status>\d{3})\s*\|\s*(?P<msg>.+)$',
    re.IGNORECASE,
)

# Linux Syslog format:
# Jun 30 19:52:22 server sshd[1245]: Invalid user admin from 10.0.12.5 port 55621 [Status: 401]
SYSLOG_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<msg>.+)$'
)

IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
ISO_TS_RE = re.compile(r'\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b')
STATUS_INLINE_RE = re.compile(r'(?:\bstatus(?:\s*code)?[:=\s]+|HTTP/\d\.\d"\s+)(\d{3})\b', re.IGNORECASE)


class LogParseError(ValueError):
    """Raised when a log input cannot be parsed or fails structural validation."""


@dataclass
class ParseReport:
    """Diagnostics produced during log ingestion and normalization."""

    detected_format: str
    total_lines: int
    parsed_rows: int
    skipped_rows: int
    malformed_timestamps: int = 0
    missing_ips: int = 0
    missing_status_codes: int = 0
    warnings: list[str] = field(default_factory=list)


def _read_text_lines(file_path: str) -> list[str]:
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Log file '{file_path}' not found.")
    if os.path.getsize(file_path) == 0:
        raise LogParseError("Uploaded file is empty (0 bytes).")

    with open(file_path, "rb") as raw_f:
        raw_bytes = raw_f.read()

    # Reject likely binary payloads containing NUL bytes
    if b"\x00" in raw_bytes[:4096]:
        raise LogParseError("Unsupported binary file detected. Please upload a text-based .csv, .log, .txt, or .json/.jsonl file.")

    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            text = raw_bytes.decode(encoding)
            return text.splitlines()
        except UnicodeDecodeError:
            continue

    raise LogParseError("Unable to decode file as UTF-8 or Latin-1 text.")


def _map_csv_columns(df: pd.DataFrame) -> pd.DataFrame:
    lower_to_actual = {str(col).strip().lower(): col for col in df.columns}
    rename_map: dict[Any, str] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        if canonical in df.columns:
            continue
        for alias in aliases:
            if alias in lower_to_actual:
                rename_map[lower_to_actual[alias]] = canonical
                break
    if rename_map:
        df = df.rename(columns=rename_map)
    return df


def _parse_apache_timestamp(ts_str: str) -> pd.Timestamp:
    # Example: 30/Jun/2026:19:52:22 +0000
    cleaned = ts_str.split(" ")[0]
    try:
        return pd.to_datetime(datetime.strptime(cleaned, "%d/%b/%Y:%H:%M:%S"))
    except ValueError:
        return pd.to_datetime(ts_str, errors="coerce")


def _parse_syslog_timestamp(ts_str: str) -> pd.Timestamp:
    # Example: Jun 30 19:52:22 (no year in RFC 3164 syslog; use current year)
    current_year = datetime.now().year
    try:
        return pd.to_datetime(datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S"))
    except ValueError:
        return pd.to_datetime(ts_str, errors="coerce")


def _parse_text_line(line: str, default_ts: datetime) -> tuple[dict[str, Any], str]:
    """Parses a single raw log line, returning normalized dict and format tag."""
    m_apache = APACHE_NGINX_RE.match(line)
    if m_apache:
        ts = _parse_apache_timestamp(m_apache.group("ts"))
        return {
            "timestamp": ts,
            "ip_address": m_apache.group("ip"),
            "status_code": int(m_apache.group("status")),
            "message": m_apache.group("msg").strip() or line,
            "raw_log": line,
        }, "Apache/Nginx Access Log"

    m_pipe = PIPE_EVENT_RE.match(line)
    if m_pipe:
        ts = pd.to_datetime(m_pipe.group("ts").strip(), errors="coerce")
        return {
            "timestamp": ts,
            "ip_address": m_pipe.group("ip").strip(),
            "status_code": int(m_pipe.group("status")),
            "message": m_pipe.group("msg").strip(),
            "raw_log": line,
        }, "Pipe-Delimited Event Log"

    m_sys = SYSLOG_RE.match(line)
    if m_sys:
        ts = _parse_syslog_timestamp(m_sys.group("ts"))
        msg = m_sys.group("msg").strip()
        ip_match = IPV4_RE.search(msg)
        status_match = STATUS_INLINE_RE.search(msg)
        return {
            "timestamp": ts,
            "ip_address": ip_match.group(0) if ip_match else m_sys.group("host"),
            "status_code": int(status_match.group(1)) if status_match else 0,
            "message": msg,
            "raw_log": line,
        }, "Linux Syslog"

    # Generic plaintext line fallback: extract timestamp, IP, and status if present
    ts_match = ISO_TS_RE.search(line)
    ts = pd.to_datetime(ts_match.group(1), errors="coerce") if ts_match else pd.NaT
    ip_match = IPV4_RE.search(line)
    status_match = STATUS_INLINE_RE.search(line)
    return {
        "timestamp": ts,
        "ip_address": ip_match.group(0) if ip_match else "unknown",
        "status_code": int(status_match.group(1)) if status_match else 0,
        "message": line,
        "raw_log": line,
    }, "Plaintext Log"


def _looks_like_csv(lines: list[str], ext: str) -> bool:
    if ext == ".csv":
        return True
    if not lines:
        return False
    first = lines[0].lower()
    has_comma = "," in first
    header_hits = sum(
        1 for aliases in COLUMN_ALIASES.values() if any(a in first for a in aliases)
    )
    return has_comma and header_hits >= 2


def _looks_like_json(lines: list[str], ext: str) -> bool:
    if ext in (".json", ".jsonl", ".ndjson"):
        return True
    for ln in lines[:5]:
        s = ln.strip()
        if s:
            return s.startswith("{") or s.startswith("[")
    return False


def _normalize_dataframe(
    df: pd.DataFrame, detected_format: str, total_lines: int
) -> tuple[pd.DataFrame, ParseReport]:
    if df.empty:
        raise LogParseError("No log records found in the uploaded file.")

    df = df.copy()
    warnings: list[str] = []

    if "message" not in df.columns:
        raise LogParseError(
            "Missing required log message column. Expected 'message' (or alias such as 'msg', 'log', 'event')."
        )

    if "timestamp" not in df.columns:
        df["timestamp"] = pd.NaT
        warnings.append("No timestamp column/pattern detected; defaulted missing timestamps to analysis time.")
    if "ip_address" not in df.columns:
        df["ip_address"] = "unknown"
        warnings.append("No IP address column/pattern detected; labeled source IP as 'unknown'.")
    if "status_code" not in df.columns:
        df["status_code"] = 0
        warnings.append("No status_code column/pattern detected; set missing status codes to 0.")

    # Coerce timestamps safely
    parsed_ts = pd.to_datetime(df["timestamp"], errors="coerce")
    malformed_ts = int(parsed_ts.isna().sum())
    if malformed_ts == len(df):
        fallback_now = pd.Timestamp.now().floor("s")
        parsed_ts = pd.Series([fallback_now] * len(df), index=df.index)
        warnings.append("All timestamps were missing or unparseable; used current timestamp as fallback.")
    elif malformed_ts > 0:
        # Forward/backward fill neighboring timestamps before falling back to now
        parsed_ts = parsed_ts.ffill().bfill().fillna(pd.Timestamp.now().floor("s"))
        warnings.append(f"{malformed_ts} row(s) had missing/malformed timestamps and were interpolated.")
    df["timestamp"] = parsed_ts

    # Coerce IP addresses
    df["ip_address"] = df["ip_address"].astype(str).str.strip()
    missing_ip_mask = df["ip_address"].isin(["", "nan", "None", "null", "NaN"])
    missing_ips = int(missing_ip_mask.sum())
    if missing_ips > 0:
        df.loc[missing_ip_mask, "ip_address"] = "unknown"
        warnings.append(f"{missing_ips} row(s) had missing IP addresses (set to 'unknown').")

    # Coerce status codes (0 indicates unknown/non-HTTP log entry)
    numeric_status = pd.to_numeric(df["status_code"], errors="coerce")
    missing_status = int(numeric_status.isna().sum())
    if missing_status > 0:
        warnings.append(f"{missing_status} row(s) had non-numeric/missing status codes (set to 0).")
    df["status_code"] = numeric_status.fillna(0).astype(int)

    # Clean messages & drop completely blank rows
    df["message"] = df["message"].fillna("").astype(str).str.strip()
    empty_msg_mask = df["message"] == ""
    skipped_empty = int(empty_msg_mask.sum())
    if skipped_empty > 0:
        df = df[~empty_msg_mask].copy()
        warnings.append(f"Skipped {skipped_empty} row(s) with empty log messages.")

    if df.empty:
        raise LogParseError("All rows had empty log messages after validation.")

    if "raw_log" not in df.columns:
        df["raw_log"] = df.apply(
            lambda r: f"{r['timestamp']} | {r['ip_address']} | {r['status_code']} | {r['message']}",
            axis=1,
        )

    # Temporal features required by FeatureExtractor
    df["hour"] = df["timestamp"].dt.hour
    df["day_of_week"] = df["timestamp"].dt.dayofweek
    df = df.reset_index(drop=True)

    report = ParseReport(
        detected_format=detected_format,
        total_lines=total_lines,
        parsed_rows=len(df),
        skipped_rows=max(0, total_lines - len(df)),
        malformed_timestamps=malformed_ts,
        missing_ips=missing_ips,
        missing_status_codes=missing_status,
        warnings=warnings,
    )
    return df, report


def parse_log_file(file_path: str) -> tuple[pd.DataFrame, ParseReport]:
    """Parses a supported log file into a normalized DataFrame and ParseReport."""
    ext = os.path.splitext(file_path)[1].lower()
    lines = _read_text_lines(file_path)
    non_empty_lines = [ln.strip() for ln in lines if ln.strip()]
    if not non_empty_lines:
        raise LogParseError("Uploaded file contains only whitespace/blank lines.")

    if _looks_like_json(non_empty_lines, ext):
        raw_text = "\n".join(non_empty_lines)
        records: list[dict[str, Any]] = []
        if raw_text.lstrip().startswith("["):
            try:
                loaded = json.loads(raw_text)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            except json.JSONDecodeError as exc:
                raise LogParseError(f"Invalid JSON log array: {exc}") from exc
        else:
            skipped_json = 0
            for ln in non_empty_lines:
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        records.append(obj)
                    else:
                        skipped_json += 1
                except json.JSONDecodeError:
                    skipped_json += 1
            if not records:
                raise LogParseError("No valid JSON objects found in JSONL log file.")
        df = _map_csv_columns(pd.DataFrame(records))
        return _normalize_dataframe(df, "JSON / JSONL Logs", len(non_empty_lines))

    if _looks_like_csv(non_empty_lines, ext):
        try:
            df = pd.read_csv(file_path, on_bad_lines="skip")
        except Exception as exc:
            raise LogParseError(f"Failed to parse CSV log file: {exc}") from exc
        df = _map_csv_columns(df)
        if "message" not in df.columns:
            # If user uploaded a .csv without headers or single-column raw log lines, fail clearly for CSV
            missing = [c for c in ["timestamp", "ip_address", "status_code", "message"] if c not in df.columns]
            raise LogParseError(
                f"CSV schema invalid. Missing required column(s): {', '.join(missing)}. "
                "Expected headers: timestamp, ip_address, status_code, message."
            )
        return _normalize_dataframe(df, "Structured CSV", len(non_empty_lines))

    # Line-based log parsing (.log, .txt)
    default_ts = datetime.now().replace(microsecond=0)
    parsed_records: list[dict[str, Any]] = []
    format_counts: dict[str, int] = {}

    for line in non_empty_lines:
        rec, fmt = _parse_text_line(line, default_ts)
        parsed_records.append(rec)
        format_counts[fmt] = format_counts.get(fmt, 0) + 1

    dominant_format = max(format_counts, key=format_counts.get) if format_counts else "Plaintext Log"
    df = pd.DataFrame(parsed_records)
    return _normalize_dataframe(df, dominant_format, len(non_empty_lines))
