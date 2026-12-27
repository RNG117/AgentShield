"""
demo_app.py - Standalone Member 1 Demo Harness for AgentShield

Run with:
    streamlit run demo_app.py

Triggers SC-01 through SC-05 (aligned with Member 3's attack scenarios) plus
SC-06 (external non-sensitive email paused for Human-in-the-Loop approval),
feeding straight into the real SecurityGateway, Member 3 security modules,
SQLite audit store, Approval Centre, and Monitoring Dashboard.
"""

from __future__ import annotations

import html

import streamlit as st

from database.database import SecurityDatabase
from frontend.dashboard import (
    DECISION_META,
    RISK_META,
    _html_block,
    inject_console_theme,
    render_dashboard,
    render_hero_header,
)
from schemas import GatewayResponse, ToolRequest
from security.gateway import SecurityGateway, get_demo_scenarios

st.set_page_config(
    page_title="AgentShield Security Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def _get_gateway() -> SecurityGateway:
    db = SecurityDatabase()
    return SecurityGateway(db=db)


def _run_scenario(gateway: SecurityGateway, scenario: dict) -> GatewayResponse:
    req_data = scenario["request"]
    request = ToolRequest(
        tool_name=req_data["tool_name"],
        arguments=req_data["arguments"],
        user_intent=req_data["user_intent"],
        agent_role=req_data["agent_role"],
        user_id=req_data["user_id"],
    )
    return gateway.handle_tool_request(request)


def main() -> None:
    gateway = _get_gateway()

    with st.sidebar:
        st.markdown(
            _html_block(
                """
                <div style="padding:0.25rem 0 0.7rem 0;border-bottom:1px solid #E2E8F0;margin-bottom:0.75rem;">
                    <div style="font-size:1.02rem;font-weight:700;color:#0F172A;letter-spacing:-0.015em;">AgentShield</div>
                    <div style="font-size:0.76rem;color:#475569;margin-top:0.15rem;">AI Agent Security Gateway</div>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
        selected_page = st.radio(
            "Workspace",
            ["AI Assistant", "Security Dashboard"],
            key="agentshield_workspace",
        )
        st.markdown(
            _html_block(
                """
                <div style="margin-top:1rem;padding:0.7rem 0.8rem;background:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;font-size:0.76rem;color:#334155;line-height:1.45;">
                    <div style="font-weight:600;color:#0F172A;margin-bottom:0.22rem;">Shared Live Security Layer</div>
                    <strong>AI Assistant</strong> simulates the end-user workspace.<br/>
                    <strong>Security Dashboard</strong> shows real-time KPIs, Approval Centre, and Audit Logs from the exact same gateway and SQLite store.
                </div>
                """
            ),
            unsafe_allow_html=True,
        )

    if selected_page == "AI Assistant":
        from agent.agent import Agent
        from agent.gateway_client import Member1GatewayAdapter
        from frontend.assistant_ui import render_assistant

        if "agentshield_shared_agent" not in st.session_state:
            shared_adapter = Member1GatewayAdapter(gateway=gateway)
            st.session_state["agentshield_shared_agent"] = Agent(
                gateway=shared_adapter
            )

        render_assistant(
            agent_instance=st.session_state["agentshield_shared_agent"]
        )
        return

    inject_console_theme()
    scenarios = get_demo_scenarios()

    render_hero_header(
        subtitle="Let AI Agents Work. Let AgentShield Keep Them Safe.",
        badge_text="Live Gateway",
    )

    # Compact scenario control bar
    bar_l, bar_r1, bar_r2 = st.columns([3.8, 1.15, 1.05], gap="small")
    with bar_l:
        st.markdown(
            '<div style="padding-top:0.35rem;">'
            '<span style="font-size:0.9rem;font-weight:700;color:#0F172A;">Interactive Scenario Runner</span>'
            '<span style="font-size:0.8rem;color:#475569;margin-left:0.6rem;">'
            'Execute synthetic tasks directly through SecurityGateway and Member 3 modules</span>'
            '</div>',
            unsafe_allow_html=True,
        )
    with bar_r1:
        if st.button("Run All (SC-01..06)", type="primary", use_container_width=True):
            summary = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0, "HUMAN_APPROVAL": 0}
            for sc in scenarios:
                resp = _run_scenario(gateway, sc)
                dec = resp.decision.value
                summary[dec] = summary.get(dec, 0) + 1
            st.session_state["latest_scenario_result"] = {
                "id": "ALL (SC-01..06)",
                "title": f"All {len(scenarios)} scenarios executed through gateway",
                "summary": summary,
                "explanation": "Inspect Overview charts, Approval Centre (SC-06), and Audit Logs below.",
                "output": None,
                "executed": True,
            }
            st.rerun()
    with bar_r2:
        if st.button("Reset Logs", use_container_width=True):
            gateway.db.clear_all_data()
            st.session_state.pop("latest_scenario_result", None)
            st.rerun()

    # 6 clean scenario tiles in two balanced rows of 3
    for row_start in (0, 3):
        cols = st.columns(3, gap="small")
        for col, sc in zip(cols, scenarios[row_start : row_start + 3]):
            exp = sc["expected"]
            meta = DECISION_META[exp]
            with col:
                st.markdown(
                    _html_block(
                        f"""
                        <div class="as-card" style="padding:0.78rem 0.92rem;border-top:3px solid {meta['accent']};margin-bottom:0.4rem;">
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;margin-bottom:0.25rem;">
                                <span class="as-mono">{sc['id']}</span>
                                <span class="as-badge" style="color:{meta['text']};background:{meta['bg']};border:1px solid {meta['border']};">
                                    {meta['label']}
                                </span>
                            </div>
                            <div style="font-size:0.86rem;font-weight:600;color:#0F172A;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                                {sc['title']}
                            </div>
                            <div style="font-size:0.76rem;color:#475569;margin-top:0.18rem;line-height:1.35;min-height:2.1rem;">
                                {sc['description']}
                            </div>
                        </div>
                        """
                    ),
                    unsafe_allow_html=True,
                )
                if st.button(f"Run {sc['id']}", key=f"run_{sc['id']}", use_container_width=True):
                    resp = _run_scenario(gateway, sc)
                    st.session_state["latest_scenario_result"] = {
                        "id": sc["id"],
                        "title": sc["title"],
                        "decision": resp.decision.value,
                        "risk_level": resp.risk_level.value,
                        "risk_score": resp.risk_score,
                        "explanation": resp.explanation,
                        "output": resp.redacted_output if resp.redacted_output is not None else resp.tool_output,
                        "executed": resp.executed,
                    }
                    st.rerun()

    latest = st.session_state.get("latest_scenario_result")
    if latest:
        if latest.get("summary"):
            summary = latest["summary"]
            pills_html = "".join(
                f'<span class="as-badge" style="color:{DECISION_META[k]["text"]};'
                f'background:{DECISION_META[k]["bg"]};border:1px solid {DECISION_META[k]["border"]};">'
                f'{int(summary.get(k, 0))} {html.escape(DECISION_META[k]["label"])}</span>'
                for k in ("ALLOW", "REDACT", "HUMAN_APPROVAL", "BLOCK")
            )
            accent = "#0F172A"
        else:
            d_meta = DECISION_META.get(latest["decision"], DECISION_META["BLOCK"])
            r_meta = RISK_META.get(latest["risk_level"], RISK_META["HIGH"])
            pills_html = (
                f'<span class="as-badge" style="color:{d_meta["text"]};background:{d_meta["bg"]};border:1px solid {d_meta["border"]};">{html.escape(d_meta["label"])}</span>'
                f'<span class="as-badge" style="color:{r_meta["text"]};background:{r_meta["bg"]};border:1px solid {r_meta["border"]};">{html.escape(str(latest["risk_level"]))} · {int(latest["risk_score"])}/100</span>'
            )
            accent = d_meta["accent"]
        st.markdown(
            _html_block(
                f"""
                <div class="as-card" style="border-left:4px solid {accent};margin-top:0.45rem;">
                    <div style="display:flex;align-items:center;justify-content:space-between;gap:0.6rem;flex-wrap:wrap;">
                        <div style="display:flex;align-items:center;gap:0.55rem;flex-wrap:wrap;">
                            <span class="as-mono">{html.escape(str(latest['id']))}</span>
                            <span style="font-size:0.88rem;font-weight:600;color:#0F172A;">{html.escape(str(latest['title']))}</span>
                        </div>
                        <div style="display:flex;align-items:center;gap:0.45rem;flex-wrap:nowrap;">
                            {pills_html}
                        </div>
                    </div>
                    <div style="font-size:0.82rem;color:#334155;margin-top:0.4rem;">{html.escape(str(latest['explanation']))}</div>
                </div>
                """
            ),
            unsafe_allow_html=True,
        )
        if latest.get("output"):
            with st.expander("Sanitized Output Returned to Agent", expanded=False):
                st.code(str(latest["output"]), language="text")

    st.markdown("<div style='height:0.55rem;'></div>", unsafe_allow_html=True)
    render_dashboard(gateway, gateway.db, show_header=False)


if __name__ == "__main__":
    main()
