import json
import os
from datetime import datetime
from xml.sax.saxutils import escape
import pandas as pd

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from src.incident_correlator import correlate_incidents

LIMITATIONS_TEXT = (
    "Methodology & Known Limitations: Anomaly detection is performed by an unsupervised "
    "Scikit-Learn Isolation Forest model trained on baseline multi-format system logs. "
    "Signal Strength (%) reflects normalized isolation margin below the active cutoff, not a "
    "supervised accuracy guarantee. Threat categories and root-cause statements represent "
    "pattern-assisted hypotheses derived from observed log tokens, status codes, and batch "
    "frequency; analysts must verify findings against raw host/network telemetry before "
    "taking containment actions. No automated remediation is executed by LogSentrix AI."
)


def _safe_xml(text) -> str:
    return escape(str(text if text is not None else ""))


def generate_csv_report(threats, filepath):
    """Generates a CSV report from a list of threat dictionaries."""
    out_dir = os.path.dirname(filepath)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    df = pd.DataFrame(threats)
    if df.empty:
        df = pd.DataFrame(columns=[
            "id", "analysis_id", "timestamp", "ip_address", "status_code",
            "message", "threat_type", "severity", "confidence", "anomaly_score",
            "status", "xai_explanations", "remediation",
        ])
    df.to_csv(filepath, index=False)
    return filepath


def generate_json_report(threats, filepath, summary_stats=None, incidents=None, scope_label="All Recorded Runs"):
    """Generates a structured JSON security report with summary, incidents, evidence, and limitations."""
    out_dir = os.path.dirname(filepath)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    inc_list = incidents if incidents is not None else correlate_incidents(threats)
    payload = {
        "report_metadata": {
            "product": "LogSentrix AI",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "scope": scope_label,
        },
        "summary": summary_stats or {},
        "incidents": inc_list,
        "threats": threats,
        "limitations": LIMITATIONS_TEXT,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    return filepath


def generate_excel_report(summary_stats, threats, filepath, incidents=None, scope_label="All Recorded Runs"):
    """Generates a multi-sheet Excel audit workbook using openpyxl."""
    out_dir = os.path.dirname(filepath)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    total_logs = summary_stats.get("total_logs", 0) or 0
    total_anomalies = summary_stats.get("total_anomalies", len(threats))
    anom_rate = round((total_anomalies / total_logs) * 100, 2) if total_logs > 0 else 0.0

    summary_data = {
        "Metric": [
            "Report Generated Time",
            "Analysis Scope",
            "Total Logs Processed",
            "Total Anomalies Flagged",
            "Observed Anomaly Rate",
            "Batch Risk Index",
            "Mean Signal Strength",
            "Open Unresolved Alerts",
            "Methodology & Limitations",
        ],
        "Value": [
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            scope_label,
            total_logs,
            total_anomalies,
            f"{anom_rate}%",
            f"{summary_stats.get('avg_risk', 0.0)} / 100",
            f"{summary_stats.get('avg_confidence', 0.0)}%",
            summary_stats.get("open_threats", 0),
            LIMITATIONS_TEXT,
        ],
    }
    df_summary = pd.DataFrame(summary_data)

    df_threats = pd.DataFrame(threats)
    desired_cols = [
        "id", "analysis_id", "timestamp", "ip_address", "status_code",
        "message", "threat_type", "severity", "confidence", "anomaly_score",
        "status", "xai_explanations", "remediation",
    ]
    if df_threats.empty:
        df_threats = pd.DataFrame(columns=desired_cols)
    else:
        existing_cols = [c for c in desired_cols if c in df_threats.columns]
        df_threats = df_threats[existing_cols]

    inc_list = incidents if incidents is not None else correlate_incidents(threats)
    inc_rows = [
        {
            "Incident ID": inc["incident_id"],
            "Title": inc["title"],
            "Severity": inc["severity"],
            "Status": inc["status"],
            "Event Count": inc["event_count"],
            "Source IPs": ", ".join(inc["source_ips"]),
            "Start Time": inc["start_time"],
            "End Time": inc["end_time"],
            "Correlation Basis": inc["correlation_reason"],
        }
        for inc in inc_list
    ]
    df_incidents = pd.DataFrame(inc_rows) if inc_rows else pd.DataFrame(
        columns=["Incident ID", "Title", "Severity", "Status", "Event Count", "Source IPs", "Start Time", "End Time", "Correlation Basis"]
    )

    recs = []
    if not df_threats.empty:
        for threat_type, group in df_threats.groupby("threat_type"):
            first_rem = str(group.iloc[0].get("remediation", ""))
            for item in first_rem.replace("✔ ", "").split("\n"):
                if item.strip():
                    recs.append({
                        "Threat Type": threat_type,
                        "Highest Severity": group.iloc[0].get("severity", "Medium"),
                        "Recommended Investigation / Action": item.strip(),
                    })
    df_recs = pd.DataFrame(recs) if recs else pd.DataFrame(
        columns=["Threat Type", "Highest Severity", "Recommended Investigation / Action"]
    )

    with pd.ExcelWriter(filepath, engine="openpyxl") as writer:
        df_summary.to_excel(writer, sheet_name="Executive Summary", index=False)
        df_incidents.to_excel(writer, sheet_name="Correlated Incidents", index=False)
        df_threats.to_excel(writer, sheet_name="Security Alerts", index=False)
        df_recs.to_excel(writer, sheet_name="Remediation Guide", index=False)

    return filepath


def generate_pdf_report(summary_stats, threats, filepath, incidents=None, scope_label="All Recorded Runs"):
    """Generates an evidence-backed executive PDF report using ReportLab."""
    out_dir = os.path.dirname(filepath)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40,
    )

    styles = getSampleStyleSheet()
    primary_color = colors.HexColor("#1e3a8a")
    secondary_color = colors.HexColor("#0f766e")
    text_color = colors.HexColor("#1f2937")

    title_style = ParagraphStyle(
        "DocTitle", parent=styles["Heading1"], fontName="Helvetica-Bold",
        fontSize=20, textColor=primary_color, spaceAfter=8,
    )
    subtitle_style = ParagraphStyle(
        "DocSub", parent=styles["Normal"], fontName="Helvetica-Oblique",
        fontSize=9.5, textColor=colors.HexColor("#4b5563"), spaceAfter=16,
    )
    h1_style = ParagraphStyle(
        "HeadingSection", parent=styles["Heading2"], fontName="Helvetica-Bold",
        fontSize=13, textColor=primary_color, spaceBefore=12, spaceAfter=6,
        borderColor=primary_color, borderWidth=0.5, borderPadding=4,
    )
    body_style = ParagraphStyle(
        "BodyTextCustom", parent=styles["Normal"], fontName="Helvetica",
        fontSize=9.5, textColor=text_color, spaceAfter=6, leading=13,
    )
    table_header_style = ParagraphStyle(
        "TableHeader", parent=styles["Normal"], fontName="Helvetica-Bold",
        fontSize=8.5, textColor=colors.white,
    )
    table_cell_style = ParagraphStyle(
        "TableCell", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8, textColor=text_color, leading=10,
    )
    table_cell_bold_style = ParagraphStyle(
        "TableCellBold", parent=styles["Normal"], fontName="Helvetica-Bold",
        fontSize=8, textColor=text_color, leading=10,
    )

    story = []
    story.append(Paragraph("LOGSENTRIX AI - ANOMALY INTELLIGENCE REPORT", title_style))
    story.append(
        Paragraph(
            f"Generated: {_safe_xml(datetime.now().strftime('%Y-%m-%d %H:%M:%S'))} | Scope: {_safe_xml(scope_label)}",
            subtitle_style,
        )
    )

    total_logs = summary_stats.get("total_logs", 0) or 0
    total_anomalies = summary_stats.get("total_anomalies", len(threats))
    anom_rate = round((total_anomalies / total_logs) * 100, 2) if total_logs > 0 else 0.0
    inc_list = incidents if incidents is not None else correlate_incidents(threats)

    # 1. Executive Summary
    story.append(Paragraph("1. Executive Summary", h1_style))
    story.append(
        Paragraph(
            "This report summarizes automated log ingestion, Isolation Forest anomaly detection, "
            "correlated incident timelines, and evidence-backed investigative recommendations.",
            body_style,
        )
    )

    summary_table_data = [
        [Paragraph("<b>Metric</b>", table_header_style), Paragraph("<b>Observed Value</b>", table_header_style)],
        [Paragraph("Total System Logs Analyzed", table_cell_bold_style), Paragraph(f"{total_logs:,}", table_cell_style)],
        [Paragraph("Flagged Anomalous Events", table_cell_bold_style), Paragraph(f"{total_anomalies} ({anom_rate}%)", table_cell_style)],
        [Paragraph("Correlated Incidents", table_cell_bold_style), Paragraph(str(len(inc_list)), table_cell_style)],
        [Paragraph("Batch Risk Index", table_cell_bold_style), Paragraph(f"{summary_stats.get('avg_risk', 0.0)} / 100", table_cell_style)],
        [Paragraph("Mean Signal Strength", table_cell_bold_style), Paragraph(f"{summary_stats.get('avg_confidence', 0.0)}%", table_cell_style)],
        [Paragraph("Open Unresolved Alerts", table_cell_bold_style), Paragraph(str(summary_stats.get("open_threats", 0)), table_cell_style)],
    ]
    summary_table = Table(summary_table_data, colWidths=[240, 270])
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), primary_color),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f3f4f6"), colors.white]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d1d5db")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 10))

    # 2. Correlated Incidents & Severity Distribution
    story.append(Paragraph("2. Correlated Incidents & Severity Distribution", h1_style))
    if not threats:
        story.append(Paragraph("No anomalies were flagged within the selected scope.", body_style))
    else:
        t_df = pd.DataFrame(threats)
        sev_counts = t_df["severity"].value_counts().to_dict()
        cat_counts = t_df["threat_type"].value_counts().to_dict()
        sev_str = ", ".join(f"{_safe_xml(k)}: {v}" for k, v in sev_counts.items())
        cat_str = ", ".join(f"{_safe_xml(k)}: {v}" for k, v in cat_counts.items())
        story.append(Paragraph(f"<b>Severity Breakdown:</b> {sev_str}", body_style))
        story.append(Paragraph(f"<b>Category Breakdown:</b> {cat_str}", body_style))
        story.append(Spacer(1, 6))

        inc_table_data = [[
            Paragraph("<b>ID</b>", table_header_style),
            Paragraph("<b>Incident Summary</b>", table_header_style),
            Paragraph("<b>Severity</b>", table_header_style),
            Paragraph("<b>Events</b>", table_header_style),
            Paragraph("<b>Window</b>", table_header_style),
        ]]
        sev_hex_map = {
            "Critical": "#b91c1c",
            "High": "#c2410c",
            "Medium": "#b45309",
            "Low": "#1d4ed8",
        }
        for inc in inc_list[:10]:
            sev = inc.get("severity", "Medium")
            sev_hex = sev_hex_map.get(sev, "#374151")
            inc_table_data.append([
                Paragraph(_safe_xml(inc["incident_id"]), table_cell_bold_style),
                Paragraph(_safe_xml(inc["title"]), table_cell_style),
                Paragraph(f"<font color='{sev_hex}'><b>{_safe_xml(sev)}</b></font>", table_cell_style),
                Paragraph(str(inc["event_count"]), table_cell_style),
                Paragraph(_safe_xml(f"{inc['start_time']} ({inc['duration_str']})"), table_cell_style),
            ])
        inc_table = Table(inc_table_data, colWidths=[50, 215, 60, 45, 140])
        inc_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), secondary_color),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#f9fafb"), colors.white]),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(inc_table)
        story.append(Spacer(1, 10))

        # 3. Supporting Log Evidence & Explanations
        story.append(Paragraph("3. Key Anomaly Findings & Supporting Evidence", h1_style))
        for t in threats[:12]:
            sev = t.get("severity", "Medium")
            sev_hex = sev_hex_map.get(sev, "#374151")
            story.append(
                Paragraph(
                    f"<font color='{sev_hex}'><b>[{_safe_xml(sev)}]</b></font> "
                    f"<b>{_safe_xml(t.get('threat_type', ''))}</b> | "
                    f"IP: {_safe_xml(t.get('ip_address', ''))} | "
                    f"Time: {_safe_xml(t.get('timestamp', ''))} | "
                    f"Status: {_safe_xml(t.get('status_code', ''))} | "
                    f"Signal: {_safe_xml(t.get('confidence', 0))}%",
                    body_style,
                )
            )
            story.append(Paragraph(f"<i>Log Record:</i> {_safe_xml(t.get('message', ''))}", table_cell_style))
            xai_txt = t.get("xai_explanations") or "No detailed explanation recorded."
            story.append(Paragraph(f"<i>Analysis:</i> {_safe_xml(xai_txt)}", table_cell_style))
            story.append(Spacer(1, 5))

        if len(threats) > 12:
            story.append(
                Paragraph(
                    f"<i>Showing top 12 of {len(threats)} alerts in PDF summary. Export Excel, CSV, or JSON for complete records.</i>",
                    body_style,
                )
            )

        # 4. Recommended Actions
        story.append(Paragraph("4. Recommended Next Steps (Human-Verified)", h1_style))
        counter = 1
        for ut in t_df["threat_type"].unique()[:5]:
            match_t = next((item for item in threats if item.get("threat_type") == ut), None)
            if match_t and match_t.get("remediation"):
                story.append(Paragraph(f"<b>For {_safe_xml(ut)}:</b>", body_style))
                for rec_item in str(match_t["remediation"]).replace("✔ ", "").split("\n")[:3]:
                    if rec_item.strip():
                        story.append(Paragraph(f"[{counter}] {_safe_xml(rec_item.strip())}", table_cell_style))
                        counter += 1
                story.append(Spacer(1, 4))

    # 5. Limitations
    story.append(Paragraph("5. Methodology & Known Limitations", h1_style))
    story.append(Paragraph(_safe_xml(LIMITATIONS_TEXT), body_style))

    doc.build(story)
    return filepath
