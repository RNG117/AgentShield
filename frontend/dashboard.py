"""
frontend/dashboard.py - AgentShield Security Monitoring Dashboard & Approval Centre

Clean enterprise security console built for Streamlit + Plotly.
Reusable inside Member 2's main app with just two lines:
    from frontend.dashboard import render_dashboard
    render_dashboard(gateway, gateway.db)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import html
import json
from typing import Any, Dict, List, Optional

IST_TZ = timezone(timedelta(hours=5, minutes=30))

import plotly.graph_objects as go
import streamlit as st

from database.database import SecurityDatabase
from security.gateway import SecurityGateway

# ---------------------------------------------------------------------------
# Semantic Palette (Single Source of Truth — High Contrast, WCAG AA+)
# ---------------------------------------------------------------------------

DECISION_META: Dict[str, Dict[str, str]] = {
    "ALLOW": {
        "label": "ALLOW",
        "accent": "#059669",
        "text": "#065F46",
        "bg": "#ECFDF5",
        "border": "#A7F3D0",
    },
    "REDACT": {
        "label": "REDACT",
        "accent": "#D97706",
        "text": "#92400E",
        "bg": "#FFFBEB",
        "border": "#FCD34D",
    },
    "HUMAN_APPROVAL": {
        "label": "APPROVAL",
        "accent": "#EA580C",
        "text": "#9A3412",
        "bg": "#FFF7ED",
        "border": "#FDBA74",
    },
    "BLOCK": {
        "label": "BLOCK",
        "accent": "#DC2626",
        "text": "#991B1B",
        "bg": "#FEF2F2",
        "border": "#FECACA",
    },
}

RISK_META: Dict[str, Dict[str, str]] = {
    "LOW": {"accent": "#059669", "text": "#065F46", "bg": "#ECFDF5", "border": "#A7F3D0"},
    "MEDIUM": {"accent": "#D97706", "text": "#92400E", "bg": "#FFFBEB", "border": "#FCD34D"},
    "HIGH": {"accent": "#EA580C", "text": "#9A3412", "bg": "#FFF7ED", "border": "#FDBA74"},
    "CRITICAL": {"accent": "#DC2626", "text": "#991B1B", "bg": "#FEF2F2", "border": "#FECACA"},
}

TRACE_STATUS_META: Dict[str, Dict[str, str]] = {
    "PASS": {"text": "#065F46", "bg": "#ECFDF5", "border": "#A7F3D0"},
    "EXECUTED": {"text": "#065F46", "bg": "#ECFDF5", "border": "#A7F3D0"},
    "WARN": {"text": "#92400E", "bg": "#FFFBEB", "border": "#FCD34D"},
    "REDACTED": {"text": "#92400E", "bg": "#FFFBEB", "border": "#FCD34D"},
    "PAUSED": {"text": "#9A3412", "bg": "#FFF7ED", "border": "#FDBA74"},
    "FAIL": {"text": "#991B1B", "bg": "#FEF2F2", "border": "#FECACA"},
    "SKIPPED": {"text": "#334155", "bg": "#F1F5F9", "border": "#CBD5E1"},
}

# ---------------------------------------------------------------------------
# Scoped Enterprise Console CSS
# ---------------------------------------------------------------------------

CONSOLE_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --bg: #F4F6FA;
    --surface: #FFFFFF;
    --surface-subtle: #F8FAFC;
    --border: #E2E8F0;
    --border-strong: #CBD5E1;
    --text-primary: #0F172A;
    --text-secondary: #334155;
    --text-muted: #475569;
    --ease: cubic-bezier(0.22, 1, 0.36, 1);
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    color: var(--text-primary);
}

.stApp {
    background-color: var(--bg);
}

.block-container {
    max-width: 1280px;
    padding-top: 1.5rem;
    padding-bottom: 3rem;
}

/* Hide Streamlit footer chrome cleanly */
#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] {
    background: transparent;
}

/* Hero header band — restrained slate gradient */
.as-hero {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1.25rem;
    padding: 1.25rem 1.6rem;
    border-radius: 12px;
    background: linear-gradient(125deg, #0F172A 0%, #172337 58%, #1E293B 100%);
    border: 1px solid #334155;
    box-shadow: 0 8px 24px rgba(15, 23, 42, 0.12);
    margin-bottom: 1.25rem;
    flex-wrap: wrap;
}

.as-hero-left {
    display: flex;
    align-items: center;
    gap: 0.9rem;
    min-width: 0;
}

.as-logo-box {
    width: 40px;
    height: 40px;
    min-width: 40px;
    border-radius: 10px;
    background: linear-gradient(145deg, rgba(16, 185, 129, 0.22), rgba(14, 165, 233, 0.14));
    border: 1px solid rgba(52, 211, 153, 0.42);
    display: flex;
    align-items: center;
    justify-content: center;
}

.as-hero-title {
    font-size: 1.32rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #F8FAFC;
    line-height: 1.2;
    white-space: nowrap;
}

.as-hero-sub {
    font-size: 0.85rem;
    font-weight: 400;
    color: #CBD5E1;
    margin-top: 0.18rem;
    white-space: nowrap;
}

.as-hero-badges {
    display: flex;
    align-items: center;
    gap: 0.55rem;
    flex-wrap: nowrap;
}

.as-live-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.42rem;
    padding: 0.34rem 0.72rem;
    border-radius: 999px;
    background: rgba(16, 185, 129, 0.14);
    border: 1px solid rgba(52, 211, 153, 0.4);
    color: #A7F3D0;
    font-size: 0.74rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    white-space: nowrap;
}

.as-live-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #34D399;
    box-shadow: 0 0 0 3px rgba(52, 211, 153, 0.22);
}

.as-mode-pill {
    display: inline-flex;
    align-items: center;
    padding: 0.34rem 0.72rem;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.14);
    border: 1px solid rgba(148, 163, 184, 0.32);
    color: #E2E8F0;
    font-size: 0.74rem;
    font-weight: 500;
    white-space: nowrap;
}

/* KPI Grid — aligned baselines, zero wrapping */
.as-kpi-grid {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 0.75rem;
    margin-bottom: 1.25rem;
}

@media (max-width: 1080px) {
    .as-kpi-grid {
        grid-template-columns: repeat(3, minmax(0, 1fr));
    }
}

@media (max-width: 640px) {
    .as-kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
    }
}

.as-kpi-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.9rem 1rem 0.85rem 1rem;
    position: relative;
    overflow: hidden;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    transition: transform 0.2s var(--ease), box-shadow 0.2s var(--ease), border-color 0.2s var(--ease);
}

.as-kpi-card::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 3px;
    background: var(--accent, #0F172A);
}

.as-kpi-card:hover {
    transform: translateY(-2px);
    border-color: var(--border-strong);
    box-shadow: 0 8px 20px rgba(15, 23, 42, 0.07);
}

.as-kpi-label {
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.045em;
    color: var(--text-muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

.as-kpi-value {
    font-size: 1.72rem;
    font-weight: 700;
    letter-spacing: -0.025em;
    color: var(--text-primary);
    line-height: 1.25;
    margin-top: 0.2rem;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
}

.as-kpi-hint {
    font-size: 0.73rem;
    font-weight: 500;
    color: var(--text-secondary);
    margin-top: 0.15rem;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

/* Section cards */
.as-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem 1.15rem;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    transition: border-color 0.2s var(--ease), box-shadow 0.2s var(--ease);
    margin-bottom: 0.85rem;
}

.as-card:hover {
    border-color: var(--border-strong);
    box-shadow: 0 6px 16px rgba(15, 23, 42, 0.055);
}

.as-card-title {
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--text-primary);
    margin-bottom: 0.25rem;
    white-space: nowrap;
}

.as-card-sub {
    font-size: 0.78rem;
    color: var(--text-muted);
    margin-bottom: 0.6rem;
}

/* Semantic badges / pills — guaranteed single line & high contrast */
.as-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.2rem 0.56rem;
    border-radius: 6px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    white-space: nowrap;
    line-height: 1.3;
    transition: opacity 0.18s var(--ease);
}

.as-mono {
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.74rem;
    font-weight: 500;
    color: #1E293B;
    background: #F1F5F9;
    border: 1px solid #CBD5E1;
    border-radius: 5px;
    padding: 0.14rem 0.44rem;
    white-space: nowrap;
    display: inline-block;
}

/* Clean Audit Table */
.as-table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    margin-bottom: 1rem;
}

.as-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
}

.as-table th {
    text-align: left;
    padding: 0.68rem 0.85rem;
    background: #F8FAFC;
    color: #334155;
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
}

.as-table td {
    padding: 0.68rem 0.85rem;
    border-bottom: 1px solid #EEF2F6;
    color: var(--text-primary);
    vertical-align: middle;
}

.as-table tbody tr {
    transition: background-color 0.15s var(--ease);
}

.as-table tbody tr:hover {
    background-color: #F8FAFC;
}

.as-table tbody tr:last-child td {
    border-bottom: none;
}

.as-nowrap {
    white-space: nowrap;
}

.as-truncate {
    max-width: 280px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
}

/* Approval card */
.as-approval-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    flex-wrap: wrap;
    padding-bottom: 0.6rem;
    border-bottom: 1px solid #EEF2F6;
    margin-bottom: 0.65rem;
}

.as-meta-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.55rem;
    font-size: 0.78rem;
    color: var(--text-secondary);
    margin: 0.35rem 0 0.6rem 0;
}

/* Trace timeline rows */
.as-trace-row {
    display: grid;
    grid-template-columns: 118px 88px 1fr;
    gap: 0.75rem;
    align-items: start;
    padding: 0.52rem 0.65rem;
    border-bottom: 1px solid #EEF2F6;
    font-size: 0.8rem;
    transition: background-color 0.15s var(--ease);
}

.as-trace-row:hover {
    background: #F8FAFC;
}

.as-trace-row:last-child {
    border-bottom: none;
}

.as-trace-stage {
    font-family: 'JetBrains Mono', ui-monospace, monospace;
    font-size: 0.74rem;
    font-weight: 600;
    color: #1E293B;
    white-space: nowrap;
}

/* Tabs — sharp single-line tabs with smooth transitions */
.stTabs [data-baseweb="tab-list"] {
    gap: 0.35rem;
    background: var(--surface);
    border: 1px solid var(--border);
    padding: 0.3rem;
    border-radius: 10px;
    margin-bottom: 1rem;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
}

.stTabs [data-baseweb="tab"] {
    height: 36px;
    padding: 0 0.95rem;
    border-radius: 7px;
    background: transparent;
    border: 1px solid transparent;
    color: #334155 !important;
    font-weight: 600;
    font-size: 0.83rem;
    white-space: nowrap;
    transition: all 0.18s var(--ease);
}

.stTabs [data-baseweb="tab"] p {
    white-space: nowrap !important;
    font-weight: 600 !important;
    color: inherit !important;
}

.stTabs [data-baseweb="tab"]:hover {
    background: #F1F5F9;
    color: #0F172A !important;
}

.stTabs [aria-selected="true"] {
    background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%) !important;
    color: #FFFFFF !important;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.16);
}

.stTabs [data-baseweb="tab-highlight"] {
    display: none;
}

/* Buttons — clear contrast & single-line labels */
.stButton > button,
.stDownloadButton > button {
    border-radius: 8px;
    font-size: 0.81rem;
    font-weight: 600;
    padding: 0.44rem 0.85rem;
    border: 1px solid #CBD5E1;
    background: #FFFFFF;
    color: #0F172A !important;
    transition: all 0.18s var(--ease);
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}

.stButton > button p,
.stDownloadButton > button p {
    white-space: nowrap !important;
    color: inherit !important;
    font-weight: 600 !important;
}

.stButton > button:hover,
.stDownloadButton > button:hover {
    border-color: #64748B;
    background: #F8FAFC;
    transform: translateY(-1px);
    box-shadow: 0 4px 10px rgba(15, 23, 42, 0.08);
}

.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
    color: #FFFFFF !important;
    border: 1px solid #0F172A;
}

.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #1E293B 0%, #334155 100%);
    border-color: #1E293B;
}

/* Inputs & labels — high contrast */
label, .stSelectbox label, .stMultiSelect label, .stTextInput label, .stCheckbox label p {
    color: #1E293B !important;
    font-weight: 500 !important;
    font-size: 0.8rem !important;
}

/* Expanders */
div[data-testid="stExpander"] {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 9px;
    overflow: hidden;
    transition: border-color 0.2s var(--ease);
}

div[data-testid="stExpander"]:hover {
    border-color: var(--border-strong);
}

div[data-testid="stExpander"] summary p {
    font-size: 0.82rem;
    font-weight: 600;
    color: #0F172A !important;
}

/* Empty state */
.as-empty {
    background: var(--surface);
    border: 1px dashed #CBD5E1;
    border-radius: 10px;
    padding: 2rem 1.25rem;
    text-align: center;
    color: #475569;
    font-size: 0.88rem;
}

.as-empty strong {
    display: block;
    color: #0F172A;
    font-size: 0.95rem;
    margin-bottom: 0.25rem;
}
</style>
"""


def inject_console_theme() -> None:
    """Apply the AgentShield enterprise theme once per Streamlit page."""
    st.markdown(CONSOLE_CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# HTML Formatting Helpers
# ---------------------------------------------------------------------------

def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _short_fp(fp: str) -> str:
    if not fp:
        return "none"
    return f"{fp[:8]}...{fp[-6:]}" if len(fp) > 16 else fp


def _html_block(markup: str) -> str:
    """Collapse leading indentation so Streamlit Markdown never renders HTML as a code block."""
    return "".join(line.strip() for line in markup.splitlines() if line.strip())


def _short_ts(ts: str) -> str:
    """Format an ISO timestamp in Indian Standard Time (IST, UTC+05:30)."""
    if not ts:
        return "-"
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(IST_TZ).strftime("%H:%M:%S")
    except ValueError:
        return ts[:19]


def _clear_audit_filters() -> None:
    """Reset all Audit Log filter controls cleanly."""
    st.session_state["filter_decisions"] = []
    st.session_state["filter_risk"] = []
    st.session_state["filter_tools"] = []
    st.session_state["filter_search"] = ""
    st.session_state["filter_threats"] = False


def _badge_html(text: str, meta: Dict[str, str]) -> str:
    return (
        f'<span class="as-badge" style="color:{meta["text"]};'
        f'background:{meta["bg"]};border:1px solid {meta["border"]};">'
        f'{_esc(text)}</span>'
    )


def render_hero_header(subtitle: str = "Let AI Agents Work. Let AgentShield Keep Them Safe.", badge_text: str = "Gateway Active") -> None:
    shield_svg = (
        '<svg width="21" height="21" viewBox="0 0 24 24" fill="none" '
        'stroke="#6EE7B7" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>'
        '<path d="M9 12l2 2 4-4"></path></svg>'
    )
    st.markdown(
        _html_block(
            f"""
            <div class="as-hero">
                <div class="as-hero-left">
                    <div class="as-logo-box">{shield_svg}</div>
                    <div>
                        <div class="as-hero-title">AgentShield Security Console</div>
                        <div class="as-hero-sub">{_esc(subtitle)}</div>
                    </div>
                </div>
                <div class="as-hero-badges">
                    <span class="as-live-pill"><span class="as-live-dot"></span>{_esc(badge_text)}</span>
                    <span class="as-mode-pill">Code-Enforced Policy</span>
                </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def _render_kpi_strip(kpis: Dict[str, int]) -> None:
    cards = [
        ("Total Actions", kpis["total"], "Intercepted requests", "#0F172A"),
        ("Allowed", kpis["allowed"], "Executed safely", "#059669"),
        ("Blocked", kpis["blocked"], "Stopped pre-execution", "#DC2626"),
        ("Redacted", kpis["redacted"], "Masked & rescanned", "#D97706"),
        ("Threats Flagged", kpis["threats"], "Injection / DLP / Policy", "#B91C1C"),
        ("Pending Review", kpis["pending"], "Awaiting human sign-off", "#EA580C"),
    ]
    items_html = "".join(
        _html_block(
            f"""
            <div class="as-kpi-card" style="--accent:{accent};">
                <div class="as-kpi-label">{_esc(label)}</div>
                <div class="as-kpi-value">{int(value)}</div>
                <div class="as-kpi-hint">{_esc(hint)}</div>
            </div>
            """
        )
        for label, value, hint, accent in cards
    )
    st.markdown(f'<div class="as-kpi-grid">{items_html}</div>', unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Plotly Chart Builders (Exact Theme Parity)
# ---------------------------------------------------------------------------

def _base_plotly_layout(height: int = 270) -> Dict[str, Any]:
    return dict(
        height=height,
        margin=dict(l=18, r=18, t=12, b=32),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, Segoe UI, sans-serif", size=12, color="#1E293B"),
        hoverlabel=dict(
            bgcolor="#0F172A",
            bordercolor="#334155",
            font=dict(color="#F8FAFC", size=12),
        ),
    )


def _render_overview_tab(db: SecurityDatabase) -> None:
    decision_counts = db.get_decision_counts()
    risk_counts = db.get_risk_distribution()
    timeline = db.get_activity_timeline(limit=60)

    total_events = sum(decision_counts.values())
    if total_events == 0:
        st.markdown(
            _html_block(
                """
                <div class="as-empty">
                    <strong>No security telemetry recorded yet</strong>
                    Trigger a scenario above or submit a tool request through SecurityGateway to populate live charts.
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
        return

    c1, c2 = st.columns(2, gap="medium")

    with c1:
        st.markdown(
            '<div class="as-card"><div class="as-card-title">Decision Breakdown</div>'
            '<div class="as-card-sub">Final gateway enforcement outcome across all requests</div>',
            unsafe_allow_html=True,
        )
        order = ["ALLOW", "REDACT", "HUMAN_APPROVAL", "BLOCK"]
        labels = [DECISION_META[k]["label"] for k in order]
        values = [decision_counts.get(k, 0) for k in order]
        colors = [DECISION_META[k]["accent"] for k in order]

        fig = go.Figure(
            data=[
                go.Pie(
                    labels=labels,
                    values=values,
                    hole=0.62,
                    marker=dict(colors=colors, line=dict(color="#FFFFFF", width=2)),
                    textinfo="value",
                    textfont=dict(size=12, color="#FFFFFF", family="Inter, sans-serif"),
                    hovertemplate="<b>%{label}</b><br>Count: %{value} (%{percent})<extra></extra>",
                )
            ]
        )
        layout = _base_plotly_layout(260)
        layout["showlegend"] = True
        layout["legend"] = dict(
            orientation="h",
            yanchor="bottom",
            y=-0.16,
            xanchor="center",
            x=0.5,
            font=dict(color="#1E293B", size=11),
        )
        layout["annotations"] = [
            dict(
                text=f"<b>{total_events}</b><br><span style='font-size:11px;color:#475569'>events</span>",
                x=0.5,
                y=0.5,
                font=dict(size=18, color="#0F172A"),
                showarrow=False,
            )
        ]
        fig.update_layout(**layout)
        st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
        st.markdown("</div>", unsafe_allow_html=True)

    with c2:
        st.markdown(
            '<div class="as-card"><div class="as-card-title">Risk Level Distribution</div>'
            '<div class="as-card-sub">Aligned bands: LOW (0-19), MEDIUM (20-39), HIGH (40-69), CRITICAL (70-100)</div>',
            unsafe_allow_html=True,
        )
        r_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        r_vals = [risk_counts.get(k, 0) for k in r_order]
        r_colors = [RISK_META[k]["accent"] for k in r_order]

        fig_bar = go.Figure(
            data=[
                go.Bar(
                    x=r_order,
                    y=r_vals,
                    marker=dict(color=r_colors, line=dict(width=0)),
                    text=r_vals,
                    textposition="outside",
                    textfont=dict(color="#0F172A", size=12),
                    hovertemplate="<b>%{x}</b><br>Events: %{y}<extra></extra>",
                    width=0.54,
                )
            ]
        )
        layout_bar = _base_plotly_layout(260)
        layout_bar["xaxis"] = dict(
            tickfont=dict(color="#1E293B", size=11),
            linecolor="#CBD5E1",
            showgrid=False,
        )
        layout_bar["yaxis"] = dict(
            tickfont=dict(color="#475569", size=11),
            gridcolor="#E2E8F0",
            zeroline=False,
            rangemode="tozero",
            range=[0, max(max(r_vals, default=1) + 1.5, 3)],
        )
        fig_bar.update_layout(**layout_bar)
        st.plotly_chart(fig_bar, use_container_width=True, config={"displayModeBar": False})
        st.markdown("</div>", unsafe_allow_html=True)

    # Risk score activity timeline
    st.markdown(
        '<div class="as-card"><div class="as-card-title">Risk Score Activity Timeline</div>'
        '<div class="as-card-sub">Sequential risk score across recent tool requests (hover for decision details)</div>',
        unsafe_allow_html=True,
    )
    xs = [f"#{i + 1} {_short_ts(item['timestamp'])}" for i, item in enumerate(timeline)]
    ys = [item["risk_score"] for item in timeline]
    marker_colors = [
        DECISION_META.get(item["decision"], DECISION_META["BLOCK"])["accent"]
        for item in timeline
    ]
    custom_text = [
        f"Tool: {item['tool_name']}<br>Decision: {item['decision']}<br>"
        f"Level: {item['risk_level']}<br>Score: {item['risk_score']}/100"
        for item in timeline
    ]

    fig_tl = go.Figure()
    fig_tl.add_trace(
        go.Scatter(
            x=xs,
            y=ys,
            mode="lines+markers",
            line=dict(color="#64748B", width=2),
            marker=dict(size=9, color=marker_colors, line=dict(color="#FFFFFF", width=1.5)),
            hovertext=custom_text,
            hovertemplate="%{hovertext}<extra></extra>",
        )
    )
    fig_tl.add_hline(y=70, line_dash="dot", line_color="rgba(220,38,38,0.45)", annotation_text="CRITICAL (70)", annotation_font=dict(color="#991B1B", size=10))
    fig_tl.add_hline(y=40, line_dash="dot", line_color="rgba(234,88,12,0.40)", annotation_text="HIGH (40)", annotation_font=dict(color="#9A3412", size=10))
    layout_tl = _base_plotly_layout(245)
    layout_tl["xaxis"] = dict(
        tickfont=dict(color="#475569", size=10),
        showgrid=False,
        linecolor="#CBD5E1",
    )
    layout_tl["yaxis"] = dict(
        tickfont=dict(color="#475569", size=11),
        gridcolor="#E2E8F0",
        range=[-4, 108],
        title=dict(text="Risk Score", font=dict(color="#334155", size=11)),
    )
    fig_tl.update_layout(**layout_tl)
    st.plotly_chart(fig_tl, use_container_width=True, config={"displayModeBar": False})
    st.markdown("</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Approval Centre Tab (Atomic, Fingerprint-Verified, Replay-Safe)
# ---------------------------------------------------------------------------

def _render_approval_centre(gateway: SecurityGateway, db: SecurityDatabase) -> None:
    pending = db.list_approvals(status="PENDING")
    history = [a for a in db.list_approvals(limit=30) if a["status"] != "PENDING"]

    if not pending:
        st.markdown(
            _html_block(
                """
                <div class="as-empty">
                    <strong>No pending approvals</strong>
                    High-impact external actions paused by the gateway appear here with SHA-256 fingerprint binding.
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
    else:
        for item in pending:
            aid = item["approval_id"]
            risk_meta = RISK_META.get(item["risk_level"], RISK_META["HIGH"])
            has_sens = bool(item["has_sensitive_args"])
            fp_short = _short_fp(item["action_fingerprint"])

            st.markdown(
                _html_block(
                    f"""
                    <div class="as-card" style="border-left: 4px solid {risk_meta['accent']};">
                        <div class="as-approval-header">
                            <div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;">
                                <span class="as-card-title" style="margin:0;">{_esc(item['tool_name'])}</span>
                                {_badge_html('PENDING', DECISION_META['HUMAN_APPROVAL'])}
                                {_badge_html(f"{item['risk_level']} ({item['risk_score']}/100)", risk_meta)}
                            </div>
                            <span class="as-mono" title="{_esc(item['action_fingerprint'])}">SHA-256: {_esc(fp_short)}</span>
                        </div>
                        <div style="font-size:0.86rem;color:#0F172A;margin-bottom:0.4rem;">
                            <strong>User Intent:</strong> {_esc(item['user_intent'])}
                        </div>
                        <div class="as-meta-row">
                            <span><strong>ID:</strong> <span class="as-mono">{_esc(aid)}</span></span>
                            <span><strong>Role:</strong> {_esc(item['agent_role'])}</span>
                            <span><strong>Destination:</strong> {_esc(item['destination'] or 'Internal')}</span>
                            <span><strong>Created (IST):</strong> {_esc(_short_ts(item['created_at']))}</span>
                        </div>
                        <div style="font-size:0.8rem;color:#334155;background:#F8FAFC;border:1px solid #E2E8F0;border-radius:7px;padding:0.55rem 0.75rem;">
                            <strong>Risk Rationale:</strong> {_esc(item['reason'])}
                        </div>
                    </div>
                    """
                ),
                unsafe_allow_html=True,
            )

            col_raw, col_red = st.columns(2, gap="small")
            with col_raw:
                st.caption("Stored Action Preview (secrets never stored raw)")
                st.code(json.dumps(item["arguments"], indent=2, ensure_ascii=False), language="json")
            with col_red:
                st.caption("DLP-Redacted Payload Preview")
                st.code(json.dumps(item["redacted_arguments"], indent=2, ensure_ascii=False), language="json")

            if has_sens:
                st.warning(
                    "Sensitive values were detected in this request. Unredacted outbound execution remains blocked by policy; only Reject or redacted execution (if policy allows) is permitted."
                )

            note = st.text_input(
                "Reviewer note (optional)",
                key=f"note_{aid}",
                placeholder="Reason for approving or rejecting this action",
            )

            b1, b2, b3, _ = st.columns([1.2, 1.45, 1.0, 2.35])
            with b1:
                if st.button(
                    "Approve Exact",
                    key=f"approve_{aid}",
                    type="primary",
                    disabled=has_sens,
                    use_container_width=True,
                ):
                    res = gateway.resolve_approval(aid, approve=True, reviewer_note=note, use_redacted=False)
                    st.session_state["last_gateway_feedback"] = {
                        "decision": res.decision.value,
                        "message": res.explanation,
                    }
                    st.rerun()
            with b2:
                if st.button(
                    "Approve Redacted",
                    key=f"approve_red_{aid}",
                    use_container_width=True,
                ):
                    res = gateway.resolve_approval(aid, approve=True, reviewer_note=note, use_redacted=True)
                    st.session_state["last_gateway_feedback"] = {
                        "decision": res.decision.value,
                        "message": res.explanation,
                    }
                    st.rerun()
            with b3:
                if st.button("Reject", key=f"reject_{aid}", use_container_width=True):
                    res = gateway.resolve_approval(aid, approve=False, reviewer_note=note)
                    st.session_state["last_gateway_feedback"] = {
                        "decision": res.decision.value,
                        "message": res.explanation,
                    }
                    st.rerun()

    if history:
        st.markdown("#### Resolved Approval History")
        rows_html = []
        for h in history:
            st_meta = (
                DECISION_META["ALLOW"]
                if h["status"] == "EXECUTED"
                else DECISION_META["BLOCK"]
            )
            rows_html.append(
                f"<tr>"
                f'<td class="as-nowrap"><span class="as-mono">{_esc(h["approval_id"])}</span></td>'
                f'<td class="as-nowrap">{_esc(h["tool_name"])}</td>'
                f'<td class="as-nowrap">{_badge_html(h["status"], st_meta)}</td>'
                f'<td class="as-nowrap"><span class="as-mono" title="{_esc(h["action_fingerprint"])}">{_esc(_short_fp(h["action_fingerprint"]))}</span></td>'
                f'<td class="as-truncate">{_esc(h["reviewer_note"] or "-")}</td>'
                f'<td class="as-nowrap">{_esc(_short_ts(h["resolved_at"] or h["created_at"]))}</td>'
                f"</tr>"
            )
        st.markdown(
            _html_block(
                f"""
                <div class="as-table-wrap">
                    <table class="as-table">
                        <thead>
                            <tr>
                                <th>Approval ID</th>
                                <th>Tool</th>
                                <th>Status</th>
                                <th>Fingerprint</th>
                                <th>Reviewer Note</th>
                                <th>Resolved (IST)</th>
                            </tr>
                        </thead>
                        <tbody>{''.join(rows_html)}</tbody>
                    </table>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )


# ---------------------------------------------------------------------------
# Audit Logs & Security Trace Tab
# ---------------------------------------------------------------------------

def _render_audit_logs_tab(db: SecurityDatabase) -> None:
    f1, f2, f3, f4, f5 = st.columns([1.3, 1.3, 1.3, 1.4, 0.9], gap="small")
    with f1:
        decisions = st.multiselect(
            "Decision",
            options=["ALLOW", "REDACT", "HUMAN_APPROVAL", "BLOCK"],
            default=[],
            key="filter_decisions",
        )
    with f2:
        risk_levels = st.multiselect(
            "Risk Level",
            options=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
            default=[],
            key="filter_risk",
        )
    with f3:
        tools = st.multiselect(
            "Tool",
            options=["read_email", "read_file", "read_document", "query_database", "send_email", "search_web", "delete_file"],
            default=[],
            key="filter_tools",
        )
    with f4:
        search = st.text_input("Search", placeholder="intent, ID, reason...", key="filter_search")
    with f5:
        st.markdown("<div style='height:24px;'></div>", unsafe_allow_html=True)
        threats_only = st.checkbox("Threats only", key="filter_threats")

    records = db.query_audit_logs(
        decisions=decisions or None,
        risk_levels=risk_levels or None,
        tools=tools or None,
        threats_only=threats_only,
        search=search,
        limit=200,
    )

    has_active_filters = bool(decisions or risk_levels or tools or search.strip() or threats_only)

    e1, e2, e3, _ = st.columns([1.1, 1.1, 1.2, 2.8], gap="small")
    with e1:
        st.download_button(
            "Export CSV",
            data=db.export_audit_csv(),
            file_name="agentshield_audit_report.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with e2:
        st.download_button(
            "Export JSON",
            data=db.export_audit_json(),
            file_name="agentshield_audit_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with e3:
        st.button(
            "Clear Filters",
            on_click=_clear_audit_filters,
            disabled=not has_active_filters,
            use_container_width=True,
        )

    if not records:
        st.markdown(
            _html_block(
                """
                <div class="as-empty">
                    <strong>No audit events match your filters</strong>
                    Click Clear Filters or trigger a scenario to inspect live security traces.
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
        return

    rows_html: List[str] = []
    for idx, rec in enumerate(records, start=1):
        dec_meta = DECISION_META.get(rec["decision"], DECISION_META["BLOCK"])
        rsk_meta = RISK_META.get(rec["risk_level"], RISK_META["HIGH"])
        rows_html.append(
            f"<tr>"
            f'<td class="as-nowrap"><span class="as-mono">#{idx}</span></td>'
            f'<td class="as-nowrap">{_esc(_short_ts(rec["timestamp"]))}</td>'
            f'<td class="as-nowrap"><span class="as-mono">{_esc(rec["request_id"])}</span></td>'
            f'<td class="as-nowrap"><span class="as-mono">{_esc(rec["tool_name"])}</span></td>'
            f'<td class="as-nowrap">{_badge_html(dec_meta["label"], dec_meta)}</td>'
            f'<td class="as-nowrap">{_badge_html(f"{rec["risk_level"]} · {rec["risk_score"]}", rsk_meta)}</td>'
            f'<td class="as-nowrap">{_esc("Yes" if rec["executed"] else "No")}</td>'
            f'<td class="as-nowrap"><span class="as-mono" title="{_esc(rec["action_fingerprint"])}">{_esc(_short_fp(rec["action_fingerprint"]))}</span></td>'
            f'<td class="as-truncate" title="{_esc(rec["explanation"])}">{_esc(rec["explanation"])}</td>'
            f"</tr>"
        )

    st.markdown(
        _html_block(
            f"""
            <div class="as-table-wrap">
                <table class="as-table">
                    <thead>
                        <tr>
                            <th>#</th>
                            <th>Time (IST)</th>
                            <th>Request ID</th>
                            <th>Tool</th>
                            <th>Decision</th>
                            <th>Risk</th>
                            <th>Executed</th>
                            <th>Fingerprint</th>
                            <th>Explanation</th>
                        </tr>
                    </thead>
                    <tbody>{''.join(rows_html)}</tbody>
                </table>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )

    st.markdown("#### Step-by-Step Security Trace Inspector")
    for idx, rec in enumerate(records[:15], start=1):
        dec_label = DECISION_META.get(rec["decision"], {}).get("label", rec["decision"])
        title = (
            f"#{idx}  |  {_short_ts(rec['timestamp'])} IST  |  {rec['tool_name']}  |  "
            f"{dec_label} ({rec['risk_level']} {rec['risk_score']}/100)  |  {rec['request_id']}"
        )
        with st.expander(title, expanded=False):
            st.markdown(
                f'<div style="font-size:0.82rem;color:#334155;margin-bottom:0.5rem;">'
                f'<strong>User Intent:</strong> {_esc(rec["user_intent"])} &nbsp;|&nbsp; '
                f'<strong>Role:</strong> {_esc(rec["agent_role"])} &nbsp;|&nbsp; '
                f'<strong>Event:</strong> {_esc(rec["event_type"])}</div>',
                unsafe_allow_html=True,
            )
            trace_steps = rec.get("trace") or []
            if trace_steps:
                trace_html = []
                for step in trace_steps:
                    st_name = str(step.get("status", "PASS")).upper()
                    t_meta = TRACE_STATUS_META.get(st_name, TRACE_STATUS_META["SKIPPED"])
                    trace_html.append(
                        f'<div class="as-trace-row">'
                        f'<div class="as-trace-stage">{_esc(step.get("stage", ""))}</div>'
                        f'<div>{_badge_html(st_name, t_meta)}</div>'
                        f'<div style="color:#1E293B;">{_esc(step.get("summary", ""))}</div>'
                        f'</div>'
                    )
                st.markdown(
                    f'<div style="border:1px solid #E2E8F0;border-radius:8px;overflow:hidden;">'
                    f'{"".join(trace_html)}</div>',
                    unsafe_allow_html=True,
                )
            if rec.get("signals"):
                pills = " ".join(
                    f'<span class="as-mono">{_esc(sig)}</span>' for sig in rec["signals"]
                )
                st.markdown(f"<div style='margin-top:0.55rem;'>{pills}</div>", unsafe_allow_html=True)
            st.caption("Redacted-safe arguments preview")
            st.code(json.dumps(rec.get("arguments") or {}, indent=2, ensure_ascii=False), language="json")


# ---------------------------------------------------------------------------
# Public Entrypoint (Call From demo_app.py or Member 2's Main App)
# ---------------------------------------------------------------------------

def render_dashboard(
    gateway: SecurityGateway,
    db: Optional[SecurityDatabase] = None,
    *,
    show_header: bool = True,
) -> None:
    """Render the complete AgentShield Monitoring Dashboard & Approval Centre."""
    inject_console_theme()
    database = db or gateway.db

    if show_header:
        render_hero_header()

    # Show feedback from the latest approval action if present.
    feedback = st.session_state.pop("last_gateway_feedback", None)
    if feedback:
        dec = feedback.get("decision", "BLOCK")
        if dec == "ALLOW":
            st.success(f"ALLOW — {feedback['message']}")
        elif dec == "REDACT":
            st.warning(f"REDACT — {feedback['message']}")
        else:
            st.error(f"{dec} — {feedback['message']}")

    kpis = database.get_kpis()
    _render_kpi_strip(kpis)

    pending_label = f"Approval Centre ({kpis['pending']})" if kpis["pending"] else "Approval Centre"
    tab_overview, tab_approvals, tab_logs = st.tabs(
        ["Overview", pending_label, "Audit Logs"]
    )

    with tab_overview:
        _render_overview_tab(database)
    with tab_approvals:
        _render_approval_centre(gateway, database)
    with tab_logs:
        _render_audit_logs_tab(database)
