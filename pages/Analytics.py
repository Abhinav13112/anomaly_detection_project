import pandas as pd
import plotly.express as px
import streamlit as st

from src.database import get_analyses_history, get_threats
from src.ui_shell import CHART_COLORS, SEVERITY_COLORS, init_page, style_plotly_fig

# 1. Shared Shell
init_page(
    title="Analytics",
    subtitle="Severity distributions, threat categories, hourly patterns, offending hosts, and signal scores.",
)

# 2. Scope Selection
runs = get_analyses_history(limit=50)
scope_options = ["All Recorded Runs"] + [
    f"Run #{r['id']} — {r['filename']} ({r['anomalies_count']} alerts)" for r in runs
]
default_idx = 0
saved_run_id = st.session_state.get("selected_analysis_id")
if saved_run_id is not None:
    for idx, opt in enumerate(scope_options):
        if opt.startswith(f"Run #{saved_run_id} —"):
            default_idx = idx
            break

selected_scope = st.selectbox("Analytics Scope", options=scope_options, index=default_idx)
selected_analysis_id = None
if selected_scope != "All Recorded Runs":
    selected_analysis_id = int(selected_scope.split(" — ")[0].replace("Run #", ""))
    st.session_state["selected_analysis_id"] = selected_analysis_id
else:
    st.session_state["selected_analysis_id"] = None

threats_list = get_threats(analysis_id=selected_analysis_id, limit=1000)
if not threats_list:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>No Analytics Data Available</div>", unsafe_allow_html=True)
        st.write("No flagged anomalies match this scope. Run an analysis in **Log Analysis** first.")
        if st.button("Go to Log Analysis", type="primary"):
            st.switch_page("pages/Upload.py")
    st.stop()

df = pd.DataFrame([dict(row) for row in threats_list])
df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
df = df.dropna(subset=["timestamp"]).copy()
if df.empty:
    st.warning("No valid timestamps available to plot.")
    st.stop()

df["hour"] = df["timestamp"].dt.hour

# Row 1: Severity Distribution & Threat Categories
col_sev, col_types = st.columns(2)

with col_sev:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Severity Distribution</div>", unsafe_allow_html=True)
        sev_counts = df["severity"].value_counts().reset_index()
        sev_counts.columns = ["Severity", "Count"]
        fig_pie = px.pie(
            sev_counts,
            values="Count",
            names="Severity",
            hole=0.48,
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
        )
        style_plotly_fig(fig_pie, height=280)
        fig_pie.update_layout(legend=dict(orientation="h", yanchor="bottom", y=-0.12, xanchor="center", x=0.5))
        st.plotly_chart(fig_pie, use_container_width=True)

with col_types:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Detected Threat Categories</div>", unsafe_allow_html=True)
        threat_counts = df["threat_type"].value_counts().reset_index()
        threat_counts.columns = ["Category", "Count"]
        fig_bar = px.bar(
            threat_counts,
            x="Count",
            y="Category",
            orientation="h",
            color_discrete_sequence=[CHART_COLORS["blue"]],
        )
        fig_bar.update_traces(marker_line_width=0)
        style_plotly_fig(fig_bar, height=280)
        fig_bar.update_yaxes(showgrid=False, categoryorder="total ascending")
        fig_bar.update_xaxes(showgrid=True, gridcolor="#F1F5F9")
        st.plotly_chart(fig_bar, use_container_width=True)

# Row 2: Hourly Activity & Top Source IPs
col_trend, col_ip = st.columns(2)

with col_trend:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Hourly Anomaly Activity</div>", unsafe_allow_html=True)
        hourly = df.groupby("hour").size().reset_index(name="Incidents")
        hourly = pd.merge(pd.DataFrame({"hour": range(24)}), hourly, on="hour", how="left").fillna(0)
        fig_trend = px.line(
            hourly,
            x="hour",
            y="Incidents",
            labels={"hour": "Hour of Day (0–23)", "Incidents": "Alert Count"},
        )
        fig_trend.update_traces(
            line=dict(color=CHART_COLORS["red"], width=2),
            fill="tozeroy",
            fillcolor="rgba(239, 68, 68, 0.08)",
        )
        style_plotly_fig(fig_trend, height=280)
        fig_trend.update_xaxes(tickmode="linear", tick0=0, dtick=4)
        st.plotly_chart(fig_trend, use_container_width=True)

with col_ip:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Top Source IPs / Hosts</div>", unsafe_allow_html=True)
        top_ips = df["ip_address"].value_counts().head(10).reset_index()
        top_ips.columns = ["Source IP", "Alert Count"]
        fig_ips = px.bar(
            top_ips,
            x="Source IP",
            y="Alert Count",
            color_discrete_sequence=[CHART_COLORS["blue_bright"]],
        )
        fig_ips.update_traces(marker_line_width=0)
        style_plotly_fig(fig_ips, height=280)
        st.plotly_chart(fig_ips, use_container_width=True)

# Row 3: Activity Heatmap & Signal Strength Distribution
col_heat, col_hist = st.columns(2)

with col_heat:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Activity Heatmap (Hour vs Threat Category)</div>", unsafe_allow_html=True)
        pivot_df = df.groupby(["hour", "threat_type"]).size().unstack(fill_value=0)
        pivot_df.index = [f"{int(h):02d}:00" for h in pivot_df.index]
        fig_heat = px.imshow(
            pivot_df,
            labels=dict(x="Threat Category", y="Hour", color="Alerts"),
            color_continuous_scale=["#F8FAFC", "#BFDBFE", "#60A5FA", "#1D4ED8"],
        )
        style_plotly_fig(fig_heat, height=280)
        fig_heat.update_yaxes(type="category", showgrid=False)
        st.plotly_chart(fig_heat, use_container_width=True)

with col_hist:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Anomaly Signal Strength Distribution</div>", unsafe_allow_html=True)
        fig_hist = px.histogram(
            df,
            x="confidence",
            nbins=20,
            labels={"confidence": "Signal Strength (%)"},
            color_discrete_sequence=[CHART_COLORS["blue"]],
        )
        fig_hist.update_traces(marker_line_width=0.5, marker_line_color="#FFFFFF")
        style_plotly_fig(fig_hist, height=280)
        st.plotly_chart(fig_hist, use_container_width=True)
