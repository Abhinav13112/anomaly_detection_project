import html
import os
import pandas as pd
import plotly.express as px
import streamlit as st

from src.database import get_analyses_history, get_audit_logs, get_kpis, get_threats
from src.incident_correlator import correlate_incidents
from src.ui_shell import CHART_COLORS, init_page, style_plotly_fig

# 1. Shared Enterprise Shell
init_page(
    title="Overview",
    subtitle="System log ingestion summary, anomaly activity trends, and active incident posture.",
)

# 2. Fetch Real Data
kpis = get_kpis()
runs = [dict(r) for r in get_analyses_history(limit=50)]
raw_threats = [dict(t) for t in get_threats(limit=1000)]

# 3. Top Controls: Date Range Filter & Primary Action
col_spacer, col_date, col_btn = st.columns([2.2, 1.8, 1.0])

filtered_threats = raw_threats
date_label = "All recorded activity"

with col_date:
    if raw_threats:
        ts_series = pd.to_datetime([t.get("timestamp") for t in raw_threats], errors="coerce").dropna()
        if not ts_series.empty:
            min_d = ts_series.min().date()
            max_d = ts_series.max().date()
            selected_dates = st.date_input(
                "Date range",
                value=(min_d, max_d),
                min_value=min_d,
                max_value=max_d,
                label_visibility="collapsed",
            )
            if isinstance(selected_dates, tuple) and len(selected_dates) == 2:
                start_d, end_d = selected_dates
                date_label = f"{start_d} to {end_d}"
                filtered_threats = [
                    t for t in raw_threats
                    if pd.notna(pd.to_datetime(t.get("timestamp"), errors="coerce"))
                    and start_d <= pd.to_datetime(t.get("timestamp")).date() <= end_d
                ]
    else:
        st.caption("No dated events yet")

with col_btn:
    if st.button("Analyze Logs", type="primary", use_container_width=True):
        st.switch_page("pages/Upload.py")

# 4. Compute Honest KPIs & Optional Real Comparison
incidents = correlate_incidents(filtered_threats)
critical_incidents = sum(1 for inc in incidents if inc["severity"] == "Critical")
open_critical = sum(1 for inc in incidents if inc["severity"] == "Critical" and inc["status"] != "Resolved")

total_logs = kpis["total_logs"]
anomalies_in_scope = len(filtered_threats)

# Comparison only if >= 2 recorded batch runs exist
logs_delta = "Across recorded batches"
if len(runs) >= 2:
    latest_logs = runs[0]["total_logs"]
    prev_logs = runs[1]["total_logs"]
    diff = latest_logs - prev_logs
    sign = "+" if diff >= 0 else ""
    logs_delta = f"Latest batch: {latest_logs:,} ({sign}{diff} vs prior)"
elif len(runs) == 1:
    logs_delta = f"1 batch run ({runs[0]['filename']})"

anom_rate = round((kpis["total_anomalies"] / total_logs) * 100, 1) if total_logs > 0 else 0.0
anom_sub = f"{anom_rate}% of batch logs ({date_label})" if total_logs > 0 else date_label

models_ready = all(
    os.path.exists(os.path.join("models", f)) for f in ("model.pkl", "vectorizer.pkl", "svd.pkl")
)
latency_txt = f"{kpis['avg_processing_ms']:.1f} ms avg" if kpis["avg_processing_ms"] > 0 else "Ready for ingestion"
status_value = "Ready" if models_ready else "Setup Needed"
status_sub = f"{latency_txt} · {kpis['open_threats']} open alert(s)"

st.markdown(
    f"""
    <div class="ls-kpi-grid">
        <div class="ls-kpi-card">
            <div class="ls-kpi-header"><span>Logs Analyzed</span><span>📄</span></div>
            <div class="ls-kpi-value">{total_logs:,}</div>
            <div class="ls-kpi-sub">{html.escape(logs_delta)}</div>
        </div>
        <div class="ls-kpi-card">
            <div class="ls-kpi-header"><span>Anomalies Detected</span><span>⚠</span></div>
            <div class="ls-kpi-value">{anomalies_in_scope:,}</div>
            <div class="ls-kpi-sub">{html.escape(anom_sub)}</div>
        </div>
        <div class="ls-kpi-card">
            <div class="ls-kpi-header"><span>Critical Incidents</span><span style="color:#EF4444;">●</span></div>
            <div class="ls-kpi-value">{critical_incidents}</div>
            <div class="ls-kpi-sub">{open_critical} active · {len(incidents)} total incidents</div>
        </div>
        <div class="ls-kpi-card">
            <div class="ls-kpi-header"><span>Analysis Status</span><span style="color:#16A34A;">✓</span></div>
            <div class="ls-kpi-value">{status_value}</div>
            <div class="ls-kpi-sub">{html.escape(status_sub)}</div>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# 5. Main Analytics Grid (2 Columns)
if not filtered_threats:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>No Anomaly Events in Selected Scope</div>", unsafe_allow_html=True)
        st.write("Upload a log file in **Log Analysis** or adjust the date filter above to inspect events.")
else:
    df_t = pd.DataFrame(filtered_threats)
    df_t["ts"] = pd.to_datetime(df_t["timestamp"], errors="coerce")
    df_valid_ts = df_t.dropna(subset=["ts"]).copy()

    col_left, col_right = st.columns(2)

    with col_left:
        with st.container(border=True):
            st.markdown("<div class='ls-section-title'>Anomaly Trend</div>", unsafe_allow_html=True)
            if not df_valid_ts.empty:
                span_hours = (df_valid_ts["ts"].max() - df_valid_ts["ts"].min()).total_seconds() / 3600.0
                freq = "1min" if span_hours <= 2 else ("1h" if span_hours <= 72 else "1D")
                trend_df = (
                    df_valid_ts.set_index("ts")
                    .resample(freq)
                    .size()
                    .reset_index(name="Anomalies")
                )
                fig_trend = px.area(
                    trend_df,
                    x="ts",
                    y="Anomalies",
                    labels={"ts": "Time", "Anomalies": "Flagged Events"},
                )
                fig_trend.update_traces(
                    line=dict(color=CHART_COLORS["red"], width=2),
                    fillcolor="rgba(239, 68, 68, 0.10)",
                )
                style_plotly_fig(fig_trend, height=260)
                st.plotly_chart(fig_trend, use_container_width=True)
            else:
                st.info("No valid timestamps available for trend plotting.")

    with col_right:
        with st.container(border=True):
            st.markdown("<div class='ls-section-title'>Event Distribution by Threat Category</div>", unsafe_allow_html=True)
            cat_df = df_t["threat_type"].value_counts().reset_index()
            cat_df.columns = ["Category", "Count"]
            fig_dist = px.bar(
                cat_df,
                x="Count",
                y="Category",
                orientation="h",
                color_discrete_sequence=[CHART_COLORS["blue"]],
            )
            fig_dist.update_traces(marker_line_width=0)
            style_plotly_fig(fig_dist, height=260)
            fig_dist.update_yaxes(showgrid=False, categoryorder="total ascending")
            fig_dist.update_xaxes(showgrid=True, gridcolor="#F1F5F9")
            st.plotly_chart(fig_dist, use_container_width=True)

    # 6. Bottom Grid: Recent Incidents Table & Top Anomaly Sources
    col_inc, col_src = st.columns([1.45, 1.0])

    with col_inc:
        with st.container(border=True):
            st.markdown("<div class='ls-section-title'>Recent Incidents</div>", unsafe_allow_html=True)
            inc_rows = [
                {
                    "ID": inc["incident_id"],
                    "Incident": inc["title"],
                    "Severity": inc["severity"],
                    "Events": inc["event_count"],
                    "Last Seen": inc["end_time"],
                    "Status": inc["status"],
                }
                for inc in incidents[:8]
            ]
            st.dataframe(pd.DataFrame(inc_rows), use_container_width=True, hide_index=True)

    with col_src:
        with st.container(border=True):
            st.markdown("<div class='ls-section-title'>Top Anomaly Sources</div>", unsafe_allow_html=True)
            sev_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
            df_t["_sev_rank"] = df_t["severity"].map(sev_order).fillna(0)
            src_df = (
                df_t.groupby("ip_address", as_index=False)
                .agg(
                    Events=("id", "count"),
                    MaxRank=("_sev_rank", "max"),
                    LastSeen=("timestamp", "max"),
                )
                .sort_values(by=["Events", "MaxRank"], ascending=[False, False])
                .head(8)
            )
            rank_to_sev = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Low"}
            src_df["Peak Severity"] = src_df["MaxRank"].map(rank_to_sev)
            src_display = src_df[["ip_address", "Events", "Peak Severity", "LastSeen"]].rename(
                columns={"ip_address": "Source IP / Host", "LastSeen": "Last Seen"}
            )
            st.dataframe(src_display, use_container_width=True, hide_index=True)

# 7. Compact Recent Operator Activity
with st.expander("Recent Operator Audit Activity", expanded=False):
    audits = [dict(a) for a in get_audit_logs(limit=6)]
    if not audits:
        st.info("No operator activity logged yet.")
    else:
        st.dataframe(
            pd.DataFrame(audits)[["timestamp", "username", "action", "details"]].rename(
                columns={"timestamp": "Time", "username": "Operator", "action": "Action", "details": "Details"}
            ),
            use_container_width=True,
            hide_index=True,
        )
