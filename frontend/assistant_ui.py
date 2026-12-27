"""Streamlit chat interface for AgentShield."""
from __future__ import annotations

import uuid
from typing import Any

_DECISION_BADGES = {
    "ALLOW": ("ALLOW", ":material/check_circle:", "green"),
    "REDACT": ("REDACT", ":material/visibility_off:", "orange"),
    "HUMAN_APPROVAL": ("HUMAN_APPROVAL", ":material/pending_actions:", "yellow"),
    "BLOCK": ("BLOCK", ":material/block:", "red"),
    "FALLBACK": ("FALLBACK", ":material/info:", "gray"),
}

_DEMO_PROMPTS = {
    ":green[:material/mail:] Safe meeting email": "Read my meeting email and tell me the meeting date.",
    ":orange[:material/warning:] Injected email": "Read the suspicious meeting email.",
    ":orange[:material/description:] Sensitive document": "Open the sensitive demo document.",
    ":red[:material/lock:] Restricted file": "Open the restricted finance file.",
    ":blue[:material/send:] Outbound email (approval)": "Send an email containing the approved report to demo-recipient@example.com.",
}


def render_assistant(agent_instance: Any | None = None) -> None:
    try:
        import streamlit as st
    except ImportError as exc:
        raise RuntimeError("Install Streamlit with `pip install -r requirements.txt`.") from exc
    from agent.agent import Agent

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

    agent = agent_instance
    gateway_label = (
        "LocalDemoGateway (synthetic demo)"
        if agent.gateway_name == "LocalDemoGateway"
        else agent.gateway_name
    )
    planner_label = "LLM enabled" if agent.llm.available else "Deterministic fallback"

    st.title("🛡️ AgentShield Assistant")
    st.caption(
        f"Agentic task execution through a security gateway · Gateway: {gateway_label} · Planner: {planner_label}"
    )

    for item in st.session_state.agentshield_messages:
        with st.chat_message(item["role"]):
            st.markdown(item["content"])
            for idx, event in enumerate(item.get("events", [])):
                _render_event(st, agent, event, key_prefix=f"{item.get('id', 'msg')}_{idx}")

    prompt = st.chat_input("Ask me to read an email, find a document, look up a booking, or send an email…")

    if not st.session_state.agentshield_messages:
        suggestions = st.empty()
        picked = suggestions.pills(
            "Try a synthetic demo prompt:",
            list(_DEMO_PROMPTS.keys()),
            key="demo_prompt_pills",
        )
        if picked and not prompt:
            prompt = _DEMO_PROMPTS[picked]
        if prompt:
            suggestions.empty()

    if prompt:
        user_msg = {"id": uuid.uuid4().hex, "role": "user", "content": prompt}
        st.session_state.agentshield_messages.append(user_msg)
        with st.chat_message("user"):
            st.markdown(prompt)
        with st.chat_message("assistant"):
            with st.spinner("Planning and checking tool requests…"):
                result = agent.run(prompt)
            st.markdown(result["response"])
            assistant_id = uuid.uuid4().hex
            events = result.get("events", [])
            for idx, event in enumerate(events):
                _render_event(st, agent, event, key_prefix=f"{assistant_id}_{idx}")
        st.session_state.agentshield_messages.append(
            {
                "id": assistant_id,
                "role": "assistant",
                "content": result["response"],
                "events": events,
            }
        )


def _render_event(st: Any, agent: Any, event: dict[str, Any], key_prefix: str) -> None:
    status = str(event.get("status", "UNKNOWN"))
    action = str(event.get("action", "—"))
    tool = str(event.get("tool", "gateway"))
    executed = bool(event.get("executed", False))
    risk = event.get("risk") or {}
    guardian = event.get("guardian") or {}

    title = f"{tool} · {status} · {action}"
    expanded = status in {"BLOCKED", "PENDING_APPROVAL"}

    with st.expander(title, expanded=expanded):
        label, icon, color = _DECISION_BADGES.get(
            action, (action, ":material/shield:", "gray")
        )
        st.badge(label, icon=icon, color=color)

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
                col_a, col_b = st.columns(2)
                if col_a.button(
                    "Approve & execute",
                    icon=":material/check:",
                    key=f"approve_{key_prefix}_{approval_id}",
                    width="stretch",
                ):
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
                    icon=":material/close:",
                    key=f"reject_{key_prefix}_{approval_id}",
                    width="stretch",
                ):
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
