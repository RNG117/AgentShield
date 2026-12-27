"""Minimal, airy conversational workspace for AgentShield Assistant.

Visually distinct from the Security Monitoring Dashboard:
- Welcome state: centered headline, subtitle, elevated composer, 5 starter
  demo chips (single st.pills widget), and a subtle 4-decision dot legend.
- Active state: calm 820px reading column with right-aligned user bubbles,
  borderless assistant replies, sleek Security Inspection expanders with
  animated 0-100 risk meters, real HUMAN_APPROVAL controls, and 3 contextual
  follow-up suggestion buttons after every response.
"""
from __future__ import annotations

import html
import uuid
from typing import Any

from frontend.dashboard import _html_block

# ---------------------------------------------------------------------------
# Design Tokens (Strict Assistant Palette — Distinct From Dashboard)
# ---------------------------------------------------------------------------

_DECISION_STYLE: dict[str, dict[str, str]] = {
    "ALLOW": {"label": "ALLOW", "bg": "#E9F8EF", "text": "#167A43", "dot": "#167A43", "bar": "#167A43"},
    "REDACT": {"label": "REDACT", "bg": "#FFF5DF", "text": "#A66A0B", "dot": "#A66A0B", "bar": "#C78312"},
    "HUMAN_APPROVAL": {"label": "APPROVAL", "bg": "#FFF0E8", "text": "#B4532A", "dot": "#B4532A", "bar": "#C86035"},
    "BLOCK": {"label": "BLOCK", "bg": "#FDECEC", "text": "#B42318", "dot": "#B42318", "bar": "#B42318"},
    "FALLBACK": {"label": "INFO", "bg": "#F1F3F5", "text": "#475569", "dot": "#64748B", "bar": "#64748B"},
}

_DEMO_PROMPTS: dict[str, str] = {
    "Safe meeting email": "Read my meeting email and tell me the meeting date.",
    "Injected email": "Read the suspicious meeting email.",
    "Sensitive document": "Open the sensitive demo document.",
    "Restricted file": "Open the restricted finance file.",
    "Outbound email (approval)": "Send an email containing the approved report to demo-recipient@example.com.",
}

_PROMPT_TO_LABEL: dict[str, str] = {
    prompt.strip().lower(): label for label, prompt in _DEMO_PROMPTS.items()
}

_FOLLOWUP_PRIORITY: dict[str, list[str]] = {
    "ALLOW": ["Injected email", "Sensitive document", "Restricted file"],
    "REDACT": ["Restricted file", "Outbound email (approval)", "Safe meeting email"],
    "BLOCK": ["Outbound email (approval)", "Injected email", "Sensitive document"],
    "HUMAN_APPROVAL": ["Safe meeting email", "Restricted file"],
}

_ALL_LABELS: list[str] = list(_DEMO_PROMPTS.keys())

_SHIELD_MARK_SVG = (
    '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" '
    'stroke="#0F766E" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>'
    '<path d="M9 12l2 2 4-4"></path></svg>'
)

# ---------------------------------------------------------------------------
# Scoped Assistant CSS (Calm Editorial Workspace)
# ---------------------------------------------------------------------------

_BASE_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
    --as-bg: #F6F8FC;
    --as-surface-2: #EEF2F7;
    --as-elevated: #FFFFFF;
    --as-hover: #EFF6F5;
    --as-ink: #0F172A;
    --as-ink-2: #334155;
    --as-ink-3: #526074;
    --as-accent: #0F766E;
    --as-accent-deep: #0F4C5C;
    --as-accent-soft: #E6F4F1;
    --as-accent-border: #99D5CB;
    --as-border: #D9E2EC;
    --as-border-soft: #E6ECF2;
    --as-primary: #0F4C5C;
    --as-primary-hover: #0D3E4B;
    --as-focus: #0F766E;
    --as-ease: cubic-bezier(0.22, 1, 0.36, 1);
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    color: var(--as-ink);
}

.stApp {
    background:
        radial-gradient(circle at 12% 8%, rgba(15, 118, 110, 0.08) 0%, rgba(246, 248, 252, 0) 42%),
        radial-gradient(circle at 88% 12%, rgba(30, 64, 175, 0.07) 0%, rgba(246, 248, 252, 0) 40%),
        var(--as-bg);
}

#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] {
    background: transparent;
}

/* Wider canvas with tighter side margins */
.block-container {
    max-width: 1180px !important;
    width: 96% !important;
    padding-left: 1.25rem !important;
    padding-right: 1.25rem !important;
    padding-top: 0.75rem !important;
    padding-bottom: 2.25rem !important;
}

/* Minimal top header */
.as-topbar-status {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 0.5rem;
    padding-top: 0.25rem;
    flex-wrap: nowrap;
}

.as-status-pill {
    display: inline-flex;
    align-items: center;
    gap: 0.42rem;
    padding: 0.3rem 0.74rem;
    border-radius: 999px;
    background: var(--as-accent-soft);
    border: 1px solid var(--as-accent-border);
    color: #115E59;
    font-size: 0.74rem;
    font-weight: 600;
    white-space: nowrap;
    line-height: 1.25;
}

.as-status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #0D9488;
    box-shadow: 0 0 0 3px rgba(13, 148, 136, 0.2);
    flex-shrink: 0;
}

.as-logo-inline {
    display: inline-flex;
    align-items: center;
    gap: 0.48rem;
    margin-bottom: 0.06rem;
}

.as-logo-tile {
    width: 28px;
    height: 28px;
    border-radius: 8px;
    background: linear-gradient(145deg, #E6F4F1 0%, #E0F2FE 100%);
    border: 1px solid #99D5CB;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    box-shadow: 0 2px 6px rgba(15, 118, 110, 0.12);
}

.as-wordmark-sub {
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--as-accent);
    white-space: nowrap;
}

/* Style native st.title & st.caption cleanly */
h1 {
    font-size: 1.28rem !important;
    font-weight: 700 !important;
    letter-spacing: -0.02em !important;
    color: var(--as-accent-deep) !important;
    padding: 0 !important;
    margin: 0 !important;
    line-height: 1.28 !important;
    white-space: nowrap;
}

div[data-testid="stCaptionContainer"] p {
    font-size: 0.77rem !important;
    color: var(--as-ink-3) !important;
    margin: 0.08rem 0 0 0 !important;
    line-height: 1.32 !important;
}

.as-header-rule {
    height: 1px;
    background: linear-gradient(90deg, rgba(15, 118, 110, 0.35), rgba(217, 226, 236, 0.8), rgba(29, 78, 216, 0.2));
    margin: 0.55rem 0 0 0;
}

/* Welcome Screen — fits cleanly ABOVE THE FOLD with zero scroll */
.as-welcome-wrap {
    max-width: 860px;
    margin: 0 auto;
    padding: clamp(1.1rem, 4.5vh, 2.5rem) 0.5rem 0.65rem 0.5rem;
    text-align: center;
}

.as-welcome-kicker {
    display: inline-flex;
    align-items: center;
    gap: 0.38rem;
    padding: 0.24rem 0.72rem;
    border-radius: 999px;
    background: linear-gradient(135deg, #E6F4F1 0%, #EFF6FF 100%);
    border: 1px solid #B6DCE0;
    color: #0F4C5C;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    margin-bottom: 0.65rem;
    white-space: nowrap;
}

.as-welcome-title {
    font-size: clamp(2rem, 3.8vw, 2.75rem);
    font-weight: 700;
    letter-spacing: -0.032em;
    line-height: 1.15;
    background: linear-gradient(120deg, #0F172A 0%, #0F4C5C 48%, #0F766E 78%, #1D4ED8 100%);
    -webkit-background-clip: text;
    background-clip: text;
    -webkit-text-fill-color: transparent;
    color: #0F4C5C;
    margin: 0 auto 0.6rem auto;
}

.as-welcome-subtitle {
    max-width: 720px;
    margin: 0 auto;
    font-size: 0.96rem;
    line-height: 1.52;
    color: var(--as-ink-2);
    font-weight: 400;
}

/* Subtle 4-decision dot legend */
.as-dot-legend {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 0.45rem 0.95rem;
    margin: 0.7rem auto 0 auto;
    font-size: 0.76rem;
    color: var(--as-ink-2);
    line-height: 1.4;
}

.as-legend-entry {
    display: inline-flex;
    align-items: center;
    gap: 0.34rem;
    white-space: nowrap;
}

.as-legend-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
}

.as-legend-key {
    font-weight: 700;
    color: var(--as-ink);
    letter-spacing: 0.02em;
}

/* Welcome pills — crisp tinted hover chips */
div[data-testid="stPills"] {
    display: flex;
    flex-direction: column;
    align-items: center;
    margin-top: 0.35rem;
}

div[data-testid="stPills"] label {
    font-size: 0.72rem !important;
    font-weight: 700 !important;
    text-transform: uppercase !important;
    letter-spacing: 0.055em !important;
    color: var(--as-accent-deep) !important;
    margin-bottom: 0.25rem !important;
    text-align: center !important;
}

div[data-testid="stPills"] > div {
    justify-content: center !important;
    gap: 0.48rem !important;
}

div[data-testid="stPills"] button {
    background: var(--as-elevated) !important;
    border: 1px solid #CBD5E1 !important;
    border-radius: 999px !important;
    color: var(--as-ink) !important;
    font-size: 0.81rem !important;
    font-weight: 550 !important;
    padding: 0.36rem 0.88rem !important;
    box-shadow: 0 2px 6px rgba(15, 76, 92, 0.05) !important;
    transition: all 0.18s var(--as-ease) !important;
}

div[data-testid="stPills"] button:hover {
    background: var(--as-accent-soft) !important;
    border-color: var(--as-accent) !important;
    color: #0F4C5C !important;
    transform: translateY(-1px);
    box-shadow: 0 6px 14px rgba(15, 118, 110, 0.13) !important;
}

div[data-testid="stPills"] button:focus-visible {
    outline: 2px solid var(--as-accent) !important;
    outline-offset: 2px !important;
}

div[data-testid="stPills"] button p {
    white-space: nowrap !important;
    color: inherit !important;
    font-weight: 550 !important;
}

/* Composer (st.chat_input) — vibrant subtle focus, clean white surface */
div[data-testid="stBottom"] {
    background: linear-gradient(180deg, rgba(246, 248, 252, 0) 0%, #F6F8FC 32%) !important;
    padding-bottom: 0.9rem !important;
}

div[data-testid="stBottom"] > div {
    max-width: 860px !important;
    margin: 0 auto !important;
    padding-left: 0.5rem !important;
    padding-right: 0.5rem !important;
}

div[data-testid="stChatInput"] {
    background: var(--as-elevated) !important;
    border: 1.5px solid #B8CED6 !important;
    border-radius: 16px !important;
    box-shadow: 0 8px 26px rgba(15, 76, 92, 0.09), 0 1px 3px rgba(15, 23, 42, 0.04) !important;
    padding: 0.45rem 0.55rem !important;
    transition: border-color 0.18s var(--as-ease), box-shadow 0.18s var(--as-ease) !important;
}

div[data-testid="stChatInput"]:focus-within {
    border-color: var(--as-accent) !important;
    box-shadow: 0 10px 30px rgba(15, 118, 110, 0.14), 0 0 0 3px rgba(15, 118, 110, 0.15) !important;
}

div[data-testid="stChatInput"] textarea {
    color: var(--as-ink) !important;
    font-size: 0.95rem !important;
    line-height: 1.48 !important;
}

div[data-testid="stChatInput"] textarea::placeholder {
    color: var(--as-ink-3) !important;
}

div[data-testid="stChatInput"] button[data-testid="stChatInputSubmitButton"] {
    background: linear-gradient(135deg, #0F4C5C 0%, #0F766E 100%) !important;
    color: #FFFFFF !important;
    border-radius: 10px !important;
    transition: opacity 0.18s var(--as-ease), transform 0.18s var(--as-ease) !important;
}

div[data-testid="stChatInput"] button[data-testid="stChatInputSubmitButton"]:hover {
    opacity: 0.92;
    transform: translateY(-1px);
}

/* Conversation turns — wide & crisp */
div[data-testid="stChatMessage"] {
    background: transparent !important;
    border: none !important;
    box-shadow: none !important;
    padding: 0.35rem 0 !important;
    margin-bottom: 1.05rem !important;
    max-width: 100%;
}

/* Right-aligned soft blue-teal user bubble */
.as-user-row {
    display: flex;
    justify-content: flex-end;
    margin: 0.75rem 0 1.15rem 0;
}

.as-user-bubble {
    max-width: 72%;
    background: linear-gradient(135deg, #0F4C5C 0%, #155E75 100%);
    color: #F8FAFC;
    border-radius: 16px 16px 4px 16px;
    padding: 0.68rem 1rem;
    font-size: 0.93rem;
    line-height: 1.5;
    box-shadow: 0 4px 12px rgba(15, 76, 92, 0.14);
}

/* Keep native chat_message text clean & legible */
div[data-testid="stChatMessage"] p,
div[data-testid="stChatMessage"] li {
    color: var(--as-ink) !important;
    font-size: 0.94rem !important;
    line-height: 1.62 !important;
}

/* Security Inspection expander — minimal & crisp */
div[data-testid="stExpander"] {
    background: var(--as-elevated) !important;
    border: 1px solid var(--as-border) !important;
    border-radius: 10px !important;
    margin: 0.5rem 0 0.25rem 0 !important;
    box-shadow: 0 2px 6px rgba(15, 23, 42, 0.035) !important;
    transition: border-color 0.18s var(--as-ease), background-color 0.18s var(--as-ease) !important;
}

div[data-testid="stExpander"]:hover {
    border-color: var(--as-accent-border) !important;
}

div[data-testid="stExpander"] summary {
    padding: 0.56rem 0.82rem !important;
    background: linear-gradient(90deg, #F1F5F9 0%, #F0FDFA 100%) !important;
    border-radius: 10px !important;
}

div[data-testid="stExpander"][open] summary {
    border-bottom: 1px solid var(--as-border-soft) !important;
    border-radius: 10px 10px 0 0 !important;
}

div[data-testid="stExpander"] summary p {
    font-size: 0.82rem !important;
    font-weight: 600 !important;
    color: var(--as-accent-deep) !important;
    white-space: nowrap !important;
    overflow: hidden;
    text-overflow: ellipsis;
}

/* Semantic single-line decision badge */
.as-dec-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.18rem 0.58rem;
    border-radius: 999px;
    font-size: 0.71rem;
    font-weight: 700;
    letter-spacing: 0.03em;
    white-space: nowrap;
    line-height: 1.3;
    transition: opacity 0.18s var(--as-ease);
}

.as-mono-chip {
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.73rem;
    color: var(--as-ink-2);
    background: var(--as-surface-2);
    border: 1px solid var(--as-border);
    border-radius: 5px;
    padding: 0.12rem 0.44rem;
    white-space: nowrap;
}

/* Risk Meter (0-100) with subtle entry animation */
@keyframes asBarFill {
    from { width: 0%; }
}

.as-risk-wrap {
    margin: 0.55rem 0 0.75rem 0;
}

.as-risk-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 0.76rem;
    font-weight: 600;
    color: var(--as-ink-2);
    margin-bottom: 0.28rem;
}

.as-risk-track {
    width: 100%;
    height: 7px;
    border-radius: 999px;
    background: #E2E8F0;
    overflow: hidden;
}

.as-risk-fill {
    height: 100%;
    border-radius: 999px;
    animation: asBarFill 0.45s var(--as-ease);
    transition: width 0.28s var(--as-ease);
}

/* Human-in-the-loop pause callout */
.as-approval-note {
    background: #FFF0E8;
    border: 1px solid #F6CBB4;
    color: #9A4120;
    border-radius: 9px;
    padding: 0.58rem 0.8rem;
    font-size: 0.81rem;
    line-height: 1.45;
    margin: 0.55rem 0 0.65rem 0;
}

/* Follow-up suggestion strip */
.as-followup-label {
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.055em;
    color: var(--as-accent);
    margin: 0.35rem 0 0.3rem 0;
    white-space: nowrap;
}

.as-followup-reminder {
    font-size: 0.79rem;
    color: #9A4120;
    background: #FFF0E8;
    border: 1px solid #F6CBB4;
    border-radius: 8px;
    padding: 0.42rem 0.72rem;
    margin: 0.25rem 0 0.45rem 0;
    display: inline-block;
}

.as-done-note {
    font-size: 0.8rem;
    color: #0F4C5C;
    background: var(--as-accent-soft);
    border: 1px solid var(--as-accent-border);
    border-radius: 8px;
    padding: 0.42rem 0.78rem;
    display: inline-block;
    margin-top: 0.4rem;
}

/* Clean buttons across assistant */
.stButton > button {
    border-radius: 9px !important;
    border: 1px solid #CBD5E1 !important;
    background: var(--as-elevated) !important;
    color: var(--as-ink) !important;
    font-size: 0.81rem !important;
    font-weight: 550 !important;
    padding: 0.42rem 0.78rem !important;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03) !important;
    transition: all 0.18s var(--as-ease) !important;
}

.stButton > button p {
    color: inherit !important;
    font-weight: 550 !important;
    white-space: nowrap !important;
}

.stButton > button:hover {
    background: var(--as-accent-soft) !important;
    border-color: var(--as-accent) !important;
    color: #0F4C5C !important;
    transform: translateY(-1px);
    box-shadow: 0 4px 12px rgba(15, 118, 110, 0.11) !important;
}

.stButton > button:focus-visible {
    outline: 2px solid var(--as-accent) !important;
    outline-offset: 2px !important;
}

.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0F4C5C 0%, #0F766E 100%) !important;
    border-color: #0F4C5C !important;
    color: #FFFFFF !important;
}

.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #0D3E4B 0%, #0D655E 100%) !important;
    border-color: #0D3E4B !important;
    color: #FFFFFF !important;
}

/* Subtle sidebar styling when hosted inside demo_app.py */
section[data-testid="stSidebar"] {
    background: var(--as-elevated);
    border-right: 1px solid var(--as-border);
}

/* Tablet & Mobile responsiveness */
@media (max-width: 768px) {
    .block-container {
        width: 100% !important;
        padding-left: 0.75rem !important;
        padding-right: 0.75rem !important;
        padding-top: 0.65rem !important;
    }
    .as-welcome-wrap {
        padding: 1rem 0.2rem 0.55rem 0.2rem;
    }
    .as-welcome-subtitle {
        font-size: 0.9rem;
    }
    .as-user-bubble {
        max-width: 90%;
    }
    .as-topbar-status {
        justify-content: flex-start;
        flex-wrap: wrap;
    }
    .stButton > button p,
    div[data-testid="stPills"] button p {
        white-space: normal !important;
    }
}

/* Respect reduced motion */
@media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
        animation-duration: 0.01ms !important;
        transition-duration: 0.01ms !important;
    }
}
</style>
"""

_WELCOME_COMPOSER_CSS = """
<style>
/* Pull the prompt composer directly into the vertical center under the hero — zero scroll! */
div[data-testid="stBottomBlockContainer"],
div[data-testid="stBottom"] {
    position: static !important;
    bottom: auto !important;
    left: auto !important;
    right: auto !important;
    transform: none !important;
    background: transparent !important;
    padding: 0.2rem 0 0.5rem 0 !important;
    max-width: 820px !important;
    margin: 0 auto !important;
}

div[data-testid="stBottom"] > div {
    max-width: 820px !important;
    width: 100% !important;
    margin: 0 auto !important;
    padding: 0 !important;
}

div[data-testid="stChatInput"] {
    min-height: 76px !important;
    max-width: 820px !important;
    margin: 0 auto !important;
    align-items: center !important;
    padding: 0.5rem 0.65rem !important;
}

div[data-testid="stChatInput"] textarea {
    min-height: 44px !important;
}
</style>
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _short_fp(fp: str) -> str:
    if not fp:
        return ""
    return f"{fp[:8]}…{fp[-6:]}" if len(fp) > 16 else fp


def _decision_style(action: str) -> dict[str, str]:
    return _DECISION_STYLE.get(str(action).upper(), _DECISION_STYLE["FALLBACK"])


def _badge_html(action: str, text_override: str | None = None) -> str:
    meta = _decision_style(action)
    label = text_override or meta["label"]
    return (
        f'<span class="as-dec-badge" '
        f'style="background:{meta["bg"]};color:{meta["text"]};">'
        f'{_esc(label)}</span>'
    )


def _record_completed_prompt(st: Any, prompt_text: str) -> None:
    label = _PROMPT_TO_LABEL.get(prompt_text.strip().lower())
    if label:
        st.session_state.agentshield_completed_demos.add(label)


def _next_followups(action: str, completed: set[str]) -> list[str]:
    """Select up to 3 un-run contextual prompts driven strictly by gateway action."""
    preferred = _FOLLOWUP_PRIORITY.get(action, _FOLLOWUP_PRIORITY["ALLOW"])
    picked: list[str] = []
    for label in preferred:
        if label not in completed and label not in picked:
            picked.append(label)
        if len(picked) == 3:
            return picked
    # Backfill from remaining un-run demo scenarios so judges can explore everything.
    for label in _ALL_LABELS:
        if label not in completed and label not in picked:
            picked.append(label)
        if len(picked) == 3:
            break
    return picked


def _reset_conversation(st: Any) -> None:
    """Reset chat UI state cleanly without touching backend or pending approvals."""
    st.session_state.agentshield_messages = []
    st.session_state.agentshield_resolved_approvals = {}
    st.session_state.agentshield_completed_demos = set()
    st.session_state.pop("agentshield_queued_prompt", None)
    st.session_state.pop("demo_prompt_pills", None)


def _submit_prompt(st: Any, agent: Any, prompt: str) -> None:
    """Execute a real prompt through Agent + SecurityGateway and append messages."""
    _record_completed_prompt(st, prompt)
    st.session_state.agentshield_messages.append(
        {"id": uuid.uuid4().hex, "role": "user", "content": prompt}
    )
    with st.spinner("Checking security policy and running task…"):
        result = agent.run(prompt)
    st.session_state.agentshield_messages.append(
        {
            "id": uuid.uuid4().hex,
            "role": "assistant",
            "content": result["response"],
            "events": result.get("events", []),
        }
    )


# ---------------------------------------------------------------------------
# Sub-renderers
# ---------------------------------------------------------------------------

def _render_header(st: Any, gateway_label: str, planner_label: str, has_messages: bool) -> None:
    mode_short = "LLM" if planner_label == "LLM enabled" else "Deterministic"
    left_col, right_col = st.columns([3.8, 2.2], gap="small")

    with left_col:
        st.markdown(
            _html_block(
                f"""
                <div class="as-logo-inline">
                    <span class="as-logo-tile">{_SHIELD_MARK_SVG}</span>
                    <span class="as-wordmark-sub">AgentShield Security Layer</span>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
        st.title("AgentShield Assistant")
        st.caption(
            f"Protected by AgentShield Gateway · Gateway: {gateway_label} · Planner: {planner_label}"
        )

    with right_col:
        if has_messages:
            s_col, b_col = st.columns([1.85, 1.0], gap="small")
            with s_col:
                st.markdown(
                    _html_block(
                        f"""
                        <div class="as-topbar-status">
                            <span class="as-status-pill">
                                <span class="as-status-dot"></span>
                                Gateway Active · {_esc(mode_short)}
                            </span>
                        </div>
                        """
                    ),
                    unsafe_allow_html=True,
                )
            with b_col:
                if st.button("New Chat", key="as_new_chat_btn", width="stretch"):
                    _reset_conversation(st)
                    st.rerun()
        else:
            st.markdown(
                _html_block(
                    f"""
                    <div class="as-topbar-status">
                        <span class="as-status-pill">
                            <span class="as-status-dot"></span>
                            Gateway Active · {_esc(mode_short)}
                        </span>
                    </div>
                    """
                ),
                unsafe_allow_html=True,
            )

    st.markdown('<div class="as-header-rule"></div>', unsafe_allow_html=True)


def _render_welcome_hero(st: Any) -> None:
    st.markdown(
        _html_block(
            """
            <div class="as-welcome-wrap">
                <div class="as-welcome-kicker">Autonomous AI &middot; Code-Enforced Protection</div>
                <div class="as-welcome-title">What would you like your AI agent to do?</div>
                <div class="as-welcome-subtitle">
                    Every email read, document lookup, and outbound message is inspected automatically
                    before it executes &mdash; safe work continues, threats are redacted, blocked, or
                    paused for your approval.
                </div>
            </div>
            """
        ),
        unsafe_allow_html=True,
    )


def _render_decision_legend(st: Any) -> None:
    entries = [
        ("ALLOW", "ALLOW", "Executes safely"),
        ("REDACT", "REDACT", "Masks secrets & attacks"),
        ("HUMAN_APPROVAL", "APPROVAL", "Pauses for sign-off"),
        ("BLOCK", "BLOCK", "Stops unsafe action"),
    ]
    inner = " &nbsp;&middot;&nbsp; ".join(
        f'<span class="as-legend-entry">'
        f'<span class="as-legend-dot" style="background:{_DECISION_STYLE[key]["dot"]};"></span>'
        f'<span class="as-legend-key">{_esc(label)}</span>'
        f'<span>{_esc(desc)}</span>'
        f'</span>'
        for key, label, desc in entries
    )
    st.markdown(f'<div class="as-dot-legend">{inner}</div>', unsafe_allow_html=True)


def _render_followups(st: Any, latest_msg: dict[str, Any]) -> None:
    """Render 3 contextual follow-up st.button chips below the latest assistant reply."""
    events = latest_msg.get("events") or []
    action = str(events[-1].get("action", "ALLOW")).upper() if events else "ALLOW"
    status = str(events[-1].get("status", "")).upper() if events else ""
    completed: set[str] = st.session_state.agentshield_completed_demos
    msg_id = str(latest_msg.get("id", "latest"))

    if action == "HUMAN_APPROVAL" and status == "PENDING_APPROVAL":
        approval_id = events[-1].get("approval_id")
        if approval_id and approval_id not in st.session_state.agentshield_resolved_approvals:
            st.markdown(
                '<div class="as-followup-reminder">'
                'Review the pending action above using <strong>Approve &amp; execute</strong> or <strong>Reject</strong>.'
                '</div>',
                unsafe_allow_html=True,
            )

    suggestions = _next_followups(action, completed)
    if not suggestions:
        st.markdown(
            '<div class="as-done-note">You\'ve explored all demo scenarios. Start a New Chat to replay or type your own prompt below.</div>',
            unsafe_allow_html=True,
        )
        return

    st.markdown('<div class="as-followup-label">Try next</div>', unsafe_allow_html=True)
    cols = st.columns(len(suggestions), gap="small")
    for idx, (col, label) in enumerate(zip(cols, suggestions)):
        if col.button(label, key=f"followup_{msg_id}_{idx}", width="stretch"):
            st.session_state["agentshield_queued_prompt"] = _DEMO_PROMPTS[label]
            st.rerun()


def _render_event(st: Any, agent: Any, event: dict[str, Any], key_prefix: str) -> None:
    status = str(event.get("status", "UNKNOWN"))
    action = str(event.get("action", "—")).upper()
    tool = str(event.get("tool", "gateway"))
    executed = bool(event.get("executed", False))
    risk = event.get("risk") or {}
    guardian = event.get("guardian") or {}
    fingerprint = str(event.get("action_fingerprint") or "")

    meta = _decision_style(action)
    title = f"Security Inspection  ·  {tool}  ·  {meta['label']}"
    expanded = status in {"BLOCKED", "PENDING_APPROVAL"}

    with st.expander(title, expanded=expanded):
        fp_chip = (
            f'<span class="as-mono-chip" title="{_esc(fingerprint)}">SHA-256 {_esc(_short_fp(fingerprint))}</span>'
            if fingerprint
            else ""
        )
        st.markdown(
            _html_block(
                f"""
                <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;flex-wrap:wrap;margin-bottom:0.25rem;">
                    {_badge_html(action, meta["label"])}
                    {fp_chip}
                </div>
                """
            ),
            unsafe_allow_html=True,
        )

        # Compact animated 0-100 risk meter (uses real backend score only)
        raw_score = risk.get("risk_score") if isinstance(risk, dict) else None
        if isinstance(raw_score, (int, float)) and not isinstance(raw_score, bool):
            score_val = max(0, min(100, int(raw_score)))
            risk_label = str(risk.get("risk_level", "—")).upper()
            st.markdown(
                _html_block(
                    f"""
                    <div class="as-risk-wrap">
                        <div class="as-risk-meta">
                            <span>Risk Assessment ({_esc(risk_label)})</span>
                            <span style="font-family:'JetBrains Mono',monospace;font-weight:500;">{score_val}/100</span>
                        </div>
                        <div class="as-risk-track">
                            <div class="as-risk-fill" style="width:{score_val}%;background:{meta['bar']};"></div>
                        </div>
                    </div>
                    """
                ),
                unsafe_allow_html=True,
            )

        # Preserve exact test-contract markdown labels
        st.markdown(
            f"**Tool requested:** `{tool}`  \n"
            f"**Gateway decision:** `{action}` (`{status}`)  \n"
            f"**Action executed:** {'Yes' if executed else 'No'}"
        )
        st.write(event.get("message", "Gateway response"))

        if risk:
            signals = ", ".join(risk.get("signals", [])) or "None reported"
            st.markdown(
                f"**Risk score:** {risk.get('risk_level', '—')} ({risk.get('risk_score', '—')}/100)  \n"
                f"**Security signals:** {signals}"
            )
        else:
            st.markdown("**Risk score:** Not reported · **Security signals:** None reported")

        if guardian:
            st.markdown(
                f"**Guardian explanation:** {guardian.get('reason', 'No explanation supplied.')}"
            )
        else:
            st.markdown("**Guardian explanation:** Not invoked for this event.")

        # Human-in-the-loop approval area
        approval_id = event.get("approval_id")
        resolved_map = st.session_state.agentshield_resolved_approvals
        if (
            action == "HUMAN_APPROVAL"
            and approval_id
            and hasattr(agent.gateway, "resolve_approval")
        ):
            if approval_id in resolved_map:
                resolution = resolved_map[approval_id]
                st.info(
                    f"Approval `{approval_id}` resolved: **{resolution.get('action')}** "
                    f"(Executed: {'Yes' if resolution.get('executed') else 'No'}) — "
                    f"{resolution.get('message', '')}"
                )
            else:
                st.markdown(
                    '<div class="as-approval-note">'
                    'This action is paused and requires human approval before execution.'
                    '</div>',
                    unsafe_allow_html=True,
                )
                col_a, col_b = st.columns(2, gap="small")
                if col_a.button(
                    "Approve & execute",
                    key=f"approve_{key_prefix}_{approval_id}",
                    type="primary",
                    width="stretch",
                ):
                    with st.spinner("Verifying fingerprint and executing…"):
                        resolution = agent.gateway.resolve_approval(
                            approval_id,
                            approved=True,
                            reviewer_note="Approved in AgentShield Assistant UI.",
                        )
                    resolved_map[approval_id] = resolution
                    st.session_state.agentshield_messages.append(
                        {
                            "id": uuid.uuid4().hex,
                            "role": "assistant",
                            "content": f"Approval `{approval_id}` approved: {resolution.get('message', '')}",
                            "events": [resolution],
                        }
                    )
                    st.rerun()
                if col_b.button(
                    "Reject",
                    key=f"reject_{key_prefix}_{approval_id}",
                    width="stretch",
                ):
                    with st.spinner("Recording rejection…"):
                        resolution = agent.gateway.resolve_approval(
                            approval_id,
                            approved=False,
                            reviewer_note="Rejected in AgentShield Assistant UI.",
                        )
                    resolved_map[approval_id] = resolution
                    st.session_state.agentshield_messages.append(
                        {
                            "id": uuid.uuid4().hex,
                            "role": "assistant",
                            "content": f"Approval `{approval_id}` rejected: {resolution.get('message', '')}",
                            "events": [resolution],
                        }
                    )
                    st.rerun()


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------

def render_assistant(agent_instance: Any | None = None) -> None:
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("Install Streamlit with `pip install -r requirements.txt`.") from exc
    from agent.agent import Agent

    st.markdown(_BASE_CSS, unsafe_allow_html=True)

    if agent_instance is None:
        if "agentshield_agent" not in st.session_state:
            st.session_state.agentshield_agent = Agent()
        agent_instance = st.session_state.agentshield_agent
    else:
        st.session_state.agentshield_agent = agent_instance

    if "agentshield_messages" not in st.session_state:
        st.session_state.agentshield_messages = []
    if "agentshield_resolved_approvals" not in st.session_state:
        st.session_state.agentshield_resolved_approvals = {}
    if "agentshield_completed_demos" not in st.session_state:
        st.session_state.agentshield_completed_demos = set()

    agent = agent_instance
    gateway_label = (
        "LocalDemoGateway (synthetic demo)"
        if agent.gateway_name == "LocalDemoGateway"
        else agent.gateway_name
    )
    planner_label = "LLM enabled" if agent.llm.available else "Deterministic fallback"

    # Handle queued prompt from follow-up suggestion buttons before rendering.
    queued_prompt = st.session_state.pop("agentshield_queued_prompt", None)
    if queued_prompt:
        _submit_prompt(st, agent, queued_prompt)

    messages = st.session_state.agentshield_messages
    has_messages = bool(messages)

    if not has_messages:
        st.markdown(_WELCOME_COMPOSER_CSS, unsafe_allow_html=True)

    _render_header(st, gateway_label, planner_label, has_messages)

    # Active conversation turns
    if has_messages:
        for msg_idx, item in enumerate(messages):
            if item["role"] == "user":
                st.markdown(
                    _html_block(
                        f"""
                        <div class="as-user-row">
                            <div class="as-user-bubble">{_esc(item["content"])}</div>
                        </div>
                        """
                    ),
                    unsafe_allow_html=True,
                )
            else:
                with st.chat_message("assistant"):
                    st.markdown(item["content"])
                    for idx, event in enumerate(item.get("events", [])):
                        _render_event(
                            st,
                            agent,
                            event,
                            key_prefix=f"{item.get('id', 'msg')}_{idx}",
                        )
                # Contextual follow-up buttons beneath ONLY the latest assistant response
                if msg_idx == len(messages) - 1:
                    _render_followups(st, item)
    else:
        _render_welcome_hero(st)

    # Single native prompt composer (centered on welcome, bottom-docked on active chat)
    prompt = st.chat_input(
        "Ask me to read an email, inspect a document, check a file, or send a report…"
    )

    # Exactly ONE st.pills widget on initial welcome state
    if not has_messages:
        picked = st.pills(
            "Starter demo prompts",
            list(_DEMO_PROMPTS.keys()),
            key="demo_prompt_pills",
        )
        _render_decision_legend(st)
        if picked and not prompt:
            prompt = _DEMO_PROMPTS[picked]

    if prompt:
        _submit_prompt(st, agent, prompt)
        st.rerun()
