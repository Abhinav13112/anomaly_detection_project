import pandas as pd
import streamlit as st

from src.authentication import init_auth_state, load_custom_css, render_sidebar
from src.database import get_analyses_history, get_threats

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>📊 ANOMALY & THREAT ANALYTICS</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Interactive distributions, temporal patterns, offending hosts, and signal strength metrics.</p>",
    unsafe_allow_html=True,
)

# 4. Batch Run Scope Filter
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

selected_scope = st.selectbox("Analytics Scope:", options=scope_options, index=default_idx)
selected_analysis_id = None
if selected_scope != "All Recorded Runs":
    selected_analysis_id = int(selected_scope.split(" — ")[0].replace("Run #", ""))
    st.session_state["selected_analysis_id"] = selected_analysis_id
else:
    st.session_state["selected_analysis_id"] = None

# 5. Fetch Threat Alerts
threats_list = get_threats(analysis_id=selected_analysis_id, limit=1000)

if not threats_list:
    st.markdown("<div class='cyber-card' style='text-align:center;'>", unsafe_allow_html=True)
    st.subheader("⚠️ No Analytics Data Available")
    st.write("No flagged anomalies match this scope. Upload a log file on the Upload page to generate analytics.")
    if st.button("Ingest Log Files Now", use_container_width=True):
        st.switch_page("pages/Upload.py")
    st.markdown("</div>", unsafe_allow_html=True)
    st.stop()

try:
    import plotly.express as px
except ImportError:
    st.error("Plotly failed to load. Please verify requirements.txt dependencies.")
    st.stop()

# 6. Prepare DataFrame safely
df = pd.DataFrame([dict(row) for row in threats_list])
df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
df = df.dropna(subset=["timestamp"]).copy()
if df.empty:
    st.warning("No valid timestamps available to plot.")
    st.stop()

df["hour"] = df["timestamp"].dt.hour

# 7. Row 1: Severity Distribution & Categories
col_sev, col_types = st.columns(2)

with col_sev:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🔴 Severity Distribution")

    sev_counts = df["severity"].value_counts().reset_index()
    sev_counts.columns = ["Severity", "Count"]
    color_map = {"Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308", "Low": "#3b82f6"}

    fig_pie = px.pie(
        sev_counts,
        values="Count",
        names="Severity",
        hole=0.4,
        color="Severity",
        color_discrete_map=color_map,
        template="plotly_white",
    )
    fig_pie.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(t=10, b=10, l=10, r=10),
        legend=dict(orientation="h", yanchor="bottom", y=-0.1, xanchor="center", x=0.5),
    )
    st.plotly_chart(fig_pie, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

with col_types:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🛡️ Detected Threat Categories")

    threat_counts = df["threat_type"].value_counts().reset_index()
    threat_counts.columns = ["Threat Category", "Count"]

    fig_bar_types = px.bar(
        threat_counts,
        x="Count",
        y="Threat Category",
        orientation="h",
        color="Count",
        color_continuous_scale=["#b39ddb", "#4f46e5"],
        template="plotly_white",
    )
    fig_bar_types.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(t=10, b=10, l=10, r=10),
        coloraxis_showscale=False,
    )
    st.plotly_chart(fig_bar_types, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

# 8. Row 2: Hourly Trend & Top Offending Source IPs
col_trend, col_ip = st.columns(2)

with col_trend:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("📈 Hourly Anomaly Activity")

    hourly_threats = df.groupby("hour").size().reset_index(name="Incidents")
    all_hours = pd.DataFrame({"hour": range(24)})
    hourly_threats = pd.merge(all_hours, hourly_threats, on="hour", how="left").fillna(0)

    fig_trend = px.line(
        hourly_threats,
        x="hour",
        y="Incidents",
        labels={"hour": "Hour of Day (0-23)", "Incidents": "Alert Count"},
        template="plotly_white",
    )
    fig_trend.update_traces(
        line=dict(color="#6366f1", width=3),
        fill="tozeroy",
        fillcolor="rgba(99, 102, 241, 0.08)",
    )
    fig_trend.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=False, tickmode="linear", tick0=0, dtick=4),
        yaxis=dict(showgrid=True, gridcolor="rgba(0,0,0,0.08)"),
        margin=dict(t=10, b=10, l=10, r=10),
    )
    st.plotly_chart(fig_trend, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

with col_ip:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🌐 Top 10 Source IPs / Hosts")

    top_ips = df["ip_address"].value_counts().head(10).reset_index()
    top_ips.columns = ["Source IP", "Alert Count"]

    fig_ips = px.bar(
        top_ips,
        x="Source IP",
        y="Alert Count",
        color="Alert Count",
        color_continuous_scale=["#b39ddb", "#4f46e5"],
        template="plotly_white",
    )
    fig_ips.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=False),
        yaxis=dict(showgrid=True, gridcolor="rgba(0,0,0,0.08)"),
        margin=dict(t=10, b=10, l=10, r=10),
        coloraxis_showscale=False,
    )
    st.plotly_chart(fig_ips, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

# 9. Row 3: Heatmap & Signal Strength Histogram
col_heat, col_hist = st.columns(2)

with col_heat:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🔥 Activity Heatmap (Hour vs Threat Type)")

    pivot_df = df.groupby(["hour", "threat_type"]).size().unstack(fill_value=0)
    pivot_df.index = [f"{int(h):02d}:00" for h in pivot_df.index]
    fig_heat = px.imshow(
        pivot_df,
        labels=dict(x="Threat Category", y="Hour of Day", color="Occurrences"),
        color_continuous_scale="Viridis",
        template="plotly_white",
    )
    fig_heat.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        yaxis=dict(type="category"),
        margin=dict(t=10, b=10, l=10, r=10),
        coloraxis_showscale=True,
    )
    st.plotly_chart(fig_heat, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)

with col_hist:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("🎯 Anomaly Signal Strength Distribution")

    fig_hist = px.histogram(
        df,
        x="confidence",
        nbins=20,
        labels={"confidence": "Signal Strength (%)"},
        template="plotly_white",
        color_discrete_sequence=["#6366f1"],
    )
    fig_hist.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=False),
        yaxis=dict(showgrid=True, gridcolor="rgba(0,0,0,0.08)"),
        margin=dict(t=10, b=10, l=10, r=10),
    )
    st.plotly_chart(fig_hist, use_container_width=True)
    st.markdown("</div>", unsafe_allow_html=True)
