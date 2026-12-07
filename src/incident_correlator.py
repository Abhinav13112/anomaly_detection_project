"""Incident correlation and timeline grouping for LogSentrix AI.

Groups related anomaly alerts into investigable incidents using explicit,
defensible time-window and entity rules while avoiding false correlation
between unrelated log events.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
import pandas as pd

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
STATUS_RANK = {"Open": 3, "In Progress": 2, "Resolved": 1}


def _parse_ts(ts_val: Any) -> pd.Timestamp:
    parsed = pd.to_datetime(ts_val, errors="coerce")
    if pd.isna(parsed):
        return pd.Timestamp.now().floor("s")
    return parsed


def _format_duration(seconds: int) -> str:
    if seconds <= 0:
        return "Instant (<1s)"
    if seconds < 60:
        return f"{seconds}s"
    mins, secs = divmod(seconds, 60)
    if mins < 60:
        return f"{mins}m {secs}s"
    hours, mins = divmod(mins, 60)
    return f"{hours}h {mins}m"


def correlate_incidents(
    threats: list[dict[str, Any]],
    ip_window_minutes: int = 15,
    distributed_window_minutes: int = 10,
) -> list[dict[str, Any]]:
    """Groups anomaly records into correlated security incidents with event timelines."""
    if not threats:
        return []

    enriched = []
    for t in threats:
        item = dict(t)
        item["_ts"] = _parse_ts(item.get("timestamp"))
        enriched.append(item)

    enriched.sort(key=lambda x: x["_ts"])

    # Step 1: Group by (analysis_id, ip_address) within ip_window_minutes
    ip_groups: list[list[dict[str, Any]]] = []
    active_by_ip: dict[tuple[Any, str], list[dict[str, Any]]] = {}
    ip_delta = timedelta(minutes=ip_window_minutes)

    for ev in enriched:
        analysis_key = ev.get("analysis_id", "batch")
        ip = str(ev.get("ip_address", "unknown")).strip()
        if ip and ip.lower() != "unknown":
            key = (analysis_key, ip)
            grp = active_by_ip.get(key)
            if grp is not None and (ev["_ts"] - grp[-1]["_ts"]) <= ip_delta:
                grp.append(ev)
                continue
            new_grp = [ev]
            active_by_ip[key] = new_grp
            ip_groups.append(new_grp)
        else:
            ip_groups.append([ev])

    # Step 2: Merge single-event groups that share a specific non-generic threat_type within distributed_window_minutes
    dist_delta = timedelta(minutes=distributed_window_minutes)
    final_groups: list[tuple[list[dict[str, Any]], str]] = []
    pending_singles: dict[tuple[Any, str], list[dict[str, Any]]] = {}

    for grp in ip_groups:
        if len(grp) > 1:
            ip = grp[0].get("ip_address", "unknown")
            dur = _format_duration(int((grp[-1]["_ts"] - grp[0]["_ts"]).total_seconds()))
            reason = f"{len(grp)} related anomalies from source '{ip}' within {dur}"
            final_groups.append((grp, reason))
        else:
            ev = grp[0]
            t_type = str(ev.get("threat_type", "Statistical Log Anomaly"))
            if t_type == "Statistical Log Anomaly":
                final_groups.append(([ev], "Isolated statistical deviation (single event)"))
                continue
            key = (ev.get("analysis_id", "batch"), t_type)
            bucket = pending_singles.get(key)
            if bucket is not None and (ev["_ts"] - bucket[-1]["_ts"]) <= dist_delta:
                bucket.append(ev)
            else:
                pending_singles[key] = [ev]
                # Store placeholder marker to keep deterministic order
                final_groups.append((pending_singles[key], "__DIST__"))

    incidents: list[dict[str, Any]] = []
    for idx, (grp, reason) in enumerate(final_groups, start=1):
        if reason == "__DIST__":
            if len(grp) == 1:
                reason = "Isolated anomaly (no correlated events within time window)"
            else:
                ips = sorted({str(e.get("ip_address", "unknown")) for e in grp})
                dur = _format_duration(int((grp[-1]["_ts"] - grp[0]["_ts"]).total_seconds()))
                reason = (
                    f"{len(grp)} '{grp[0].get('threat_type')}' events across "
                    f"{len(ips)} source(s) within {dur}"
                )

        grp_sorted = sorted(grp, key=lambda x: x["_ts"])
        top_sev = max(grp_sorted, key=lambda x: SEVERITY_RANK.get(x.get("severity", "Low"), 1)).get("severity", "Medium")
        worst_status = max(grp_sorted, key=lambda x: STATUS_RANK.get(x.get("status", "Open"), 3)).get("status", "Open")

        # Dominant threat type in group
        type_counts: dict[str, int] = {}
        for e in grp_sorted:
            tt = str(e.get("threat_type", "Anomaly"))
            type_counts[tt] = type_counts.get(tt, 0) + 1
        primary_type = max(type_counts, key=type_counts.get)

        ips = sorted({str(e.get("ip_address", "unknown")) for e in grp_sorted})
        start_ts = grp_sorted[0]["_ts"]
        end_ts = grp_sorted[-1]["_ts"]
        duration_sec = max(0, int((end_ts - start_ts).total_seconds()))

        # Deduplicated remediation steps
        rec_steps: list[str] = []
        seen_recs: set[str] = set()
        for e in grp_sorted:
            raw_rem = str(e.get("remediation", "")).replace("✔ ", "")
            for line in raw_rem.split("\n"):
                clean = line.strip()
                if clean and clean not in seen_recs:
                    seen_recs.add(clean)
                    rec_steps.append(clean)

        clean_events = []
        for e in grp_sorted:
            copy_e = {k: v for k, v in e.items() if k != "_ts"}
            clean_events.append(copy_e)

        ip_label = ips[0] if len(ips) == 1 else f"{len(ips)} hosts ({', '.join(ips[:2])}{'...' if len(ips) > 2 else ''})"
        title = f"{primary_type} — {ip_label} ({len(clean_events)} event{'s' if len(clean_events) != 1 else ''})"

        incidents.append({
            "incident_id": f"INC-{idx:03d}",
            "title": title,
            "threat_type": primary_type,
            "severity": top_sev,
            "status": worst_status,
            "source_ips": ips,
            "event_count": len(clean_events),
            "start_time": start_ts.strftime("%Y-%m-%d %H:%M:%S"),
            "end_time": end_ts.strftime("%Y-%m-%d %H:%M:%S"),
            "duration_str": _format_duration(duration_sec),
            "avg_confidence": round(sum(float(e.get("confidence", 0.0)) for e in clean_events) / len(clean_events), 2),
            "correlation_reason": reason,
            "events": clean_events,
            "recommendations": rec_steps,
        })

    incidents.sort(
        key=lambda inc: (SEVERITY_RANK.get(inc["severity"], 1), inc["event_count"], inc["end_time"]),
        reverse=True,
    )
    # Re-number INC-001..N after priority sorting
    for i, inc in enumerate(incidents, start=1):
        inc["incident_id"] = f"INC-{i:03d}"

    return incidents
