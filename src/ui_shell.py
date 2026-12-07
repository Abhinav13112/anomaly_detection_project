"""Shared UI shell, design tokens, and chart/badge helpers for LogSentrix AI."""

from __future__ import annotations

import html
import os
import streamlit as st

from src.authentication import (
    enforce_permission,
    init_auth_state,
    load_custom_css,
    logout,
    render_sidebar,
)
from src.database import get_kpis, get_setting

CHART_COLORS = {
    "blue": "#60A5FA",
    "blue_bright": "#38BDF8",
    "blue_soft": "#DBEAFE",
    "red": "#EF4444",
    "amber": "#F59E0B",
    "green": "#16A34A",
    "slate": "#94A3B8",
}

SEVERITY_COLORS = {
    "Critical": "#EF4444",
    "High": "#F59E0B",
    "Medium": "#60A5FA",
    "Low": "#94A3B8",
}

SEVERITY_BADGE_MAP = {
    "Critical": ("● Critical", "ls-badge-critical"),
    "High": ("▲ High", "ls-badge-high"),
    "Medium": ("■ Medium", "ls-badge-medium"),
    "Low": ("○ Low", "ls-badge-low"),
}


def render_severity_badge(severity: str) -> str:
    label, css_cls = SEVERITY_BADGE_MAP.get(severity, (f"○ {severity}", "ls-badge-low"))
    return f"<span class='ls-badge {css_cls}'>{html.escape(label)}</span>"


def render_status_badge(status: str) -> str:
    if status == "Resolved":
        return "<span class='ls-badge ls-badge-success'>✓ Resolved</span>"
    if status == "In Progress":
        return "<span class='ls-badge ls-badge-medium'>◐ In Progress</span>"
    return "<span class='ls-badge ls-badge-high'>○ Open</span>"


def split_xai_explanation(xai_text: str | None) -> tuple[list[str], str]:
    """Splits stored XAI explanation string into observed evidence items and hypothesis."""
    if not xai_text:
        return [], "No detailed explanation recorded for this entry."

    text = str(xai_text).strip()
    evidence_part = text
    hypothesis_part = "Requires analyst verification against host and application telemetry."

    marker = "Hypothesis (unconfirmed):"
    if marker in text:
        before, after = text.split(marker, 1)
        evidence_part = before.strip()
        hypothesis_part = f"Hypothesis (unconfirmed): {after.strip()}"

    if evidence_part.startswith("Observed Evidence:"):
        evidence_part = evidence_part[len("Observed Evidence:"):].strip()
    evidence_part = evidence_part.rstrip(".")
    evidence_items = [item.strip() for item in evidence_part.split(";") if item.strip()]
    return evidence_items, hypothesis_part


def style_plotly_fig(fig, height: int = 300):
    """Applies consistent minimal light enterprise styling to a Plotly figure."""
    fig.update_layout(
        height=height,
        paper_bgcolor="#FFFFFF",
        plot_bgcolor="#FFFFFF",
        font=dict(family="Inter, sans-serif", size=12, color="#475569"),
        margin=dict(t=14, b=14, l=10, r=10),
        hoverlabel=dict(bgcolor="#FFFFFF", bordercolor="#CBD5E1", font=dict(color="#111827", size=12)),
    )
    fig.update_xaxes(showgrid=False, linecolor="#E2E8F0", tickfont=dict(color="#475569", size=11))
    fig.update_yaxes(showgrid=True, gridcolor="#F1F5F9", zeroline=False, tickfont=dict(color="#475569", size=11))
    return fig


def render_sidebar_shell():
    """Renders consistent enterprise sidebar header and bottom system status."""
    with st.sidebar:
        st.markdown(
            """
            <div style="padding: 4px 4px 10px 4px; border-bottom: 1px solid #E2E8F0; margin-bottom: 8px;">
                <div style="display:flex; align-items:center; gap:8px;">
                    <div style="width:28px; height:28px; border-radius:6px; background:#DBEAFE; border:1px solid #BFDBFE; display:flex; align-items:center; justify-content:center; color:#1E40AF; font-weight:700; font-size:14px;">LS</div>
                    <div>
                        <div style="font-size:0.95rem; font-weight:700; color:#111827; line-height:1.1;">LogSentrix AI</div>
                        <div style="font-size:0.72rem; color:#64748B;">Log Intelligence Platform</div>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def render_sidebar_footer():
    """Renders compact system status and sign-out action at the bottom of the sidebar."""
    models_ready = all(
        os.path.exists(os.path.join("models", fname))
        for fname in ("model.pkl", "vectorizer.pkl", "svd.pkl")
    )
    threshold = get_setting("detection_threshold", "0.08")
    dot_color = "#16A34A" if models_ready else "#F59E0B"
    status_label = "Pipeline Ready" if models_ready else "Model Missing"

    with st.sidebar:
        st.markdown(
            f"""
            <div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:8px; padding:10px 11px; margin-bottom:8px;">
                <div style="display:flex; align-items:center; gap:7px; margin-bottom:6px; padding-bottom:6px; border-bottom:1px solid #E2E8F0;">
                    <span style="width:20px; height:20px; border-radius:5px; background:#DBEAFE; border:1px solid #BFDBFE; display:inline-flex; align-items:center; justify-content:center; color:#1E40AF; font-weight:700; font-size:10px;">LS</span>
                    <span style="font-size:0.85rem; font-weight:700; color:#111827;">LogSentrix AI</span>
                </div>
                <div style="display:flex; align-items:center; justify-content:space-between; font-size:0.78rem; color:#111827; font-weight:600;">
                    <span><span style="color:{dot_color};">●</span> {status_label}</span>
                    <span style="color:#64748B; font-weight:500;">t={html.escape(str(threshold))}</span>
                </div>
                <div style="font-size:0.72rem; color:#64748B; margin-top:3px;">
                    Operator: @{html.escape(str(st.session_state.username))} ({html.escape(str(st.session_state.role))})
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Sign out", key="sidebar_signout_btn", use_container_width=True):
            logout()


def init_page(title: str, subtitle: str, required_roles: list[str] | str | None = None):
    """Initializes auth, CSS, top navigation bar, and page header consistently."""
    init_auth_state()
    if not st.session_state.authenticated:
        st.switch_page("app.py")
        st.stop()

    if required_roles is not None:
        enforce_permission(required_roles)

    load_custom_css()

    # Support standalone AppTest runs where app.py wasn't the outer shell
    if not st.session_state.get("_nav_managed", False):
        render_sidebar()

    kpis = get_kpis()
    open_alerts = kpis["open_threats"]
    notif_cls = "ls-pill ls-pill-alert" if open_alerts > 0 else "ls-pill ls-pill-ok"
    notif_txt = f"● {open_alerts} Open Alert{'s' if open_alerts != 1 else ''}" if open_alerts > 0 else "✓ No Open Alerts"

    col_bar_left, col_bar_right = st.columns([5, 3])
    with col_bar_left:
        st.markdown(
            f"<div class='ls-topbar-brand'>LogSentrix AI &nbsp;/&nbsp; <b style='color:#111827;'>{html.escape(title)}</b></div>",
            unsafe_allow_html=True,
        )
    with col_bar_right:
        c_notif, c_user, c_menu = st.columns([1.4, 1.5, 0.9])
        with c_notif:
            st.markdown(f"<div class='{notif_cls}' style='width:100%; justify-content:center;'>{notif_txt}</div>", unsafe_allow_html=True)
        with c_user:
            st.markdown(
                f"<div class='ls-pill ls-pill-blue' style='width:100%; justify-content:center;'>@{html.escape(str(st.session_state.username))} · {html.escape(str(st.session_state.role))}</div>",
                unsafe_allow_html=True,
            )
        with c_menu:
            if st.button("Sign out", key=f"top_signout_{title}", use_container_width=True):
                logout()

    st.markdown("<hr style='margin: 0.35rem 0 1rem 0; border: none; border-top: 1px solid #E2E8F0;'>", unsafe_allow_html=True)
    st.markdown(f"<h1 class='ls-page-title'>{html.escape(title)}</h1>", unsafe_allow_html=True)
    st.markdown(f"<p class='ls-page-subtitle'>{html.escape(subtitle)}</p>", unsafe_allow_html=True)
    st.markdown("<div style='height: 0.75rem;'></div>", unsafe_allow_html=True)
