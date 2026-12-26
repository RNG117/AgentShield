"""Quick smoke test for Member 3 modules. Run from the project root."""
import json
from agent.guardian import analyze_context
from security.prompt_detector import detect_prompt_injection
from security.dlp import scan_and_redact
from security.risk_engine import calculate_risk
from tests.attack_scenarios import get_scenarios

for scenario in get_scenarios():
    prompt = detect_prompt_injection(scenario["retrieved_content"])
    dlp = scan_and_redact(scenario["retrieved_content"])
    permission = {"allowed": scenario["expected_permission"]}
    guardian = analyze_context(
        user_request=scenario["user_request"],
        retrieved_content=scenario["retrieved_content"],
        requested_tool=scenario["requested_tool"],
        tool_arguments=scenario.get("tool_arguments", {}),
        prompt_detection=prompt,
        dlp_detection=dlp,
    )
    risk = calculate_risk(
        prompt_result=prompt,
        dlp_result=dlp,
        permission_result=permission,
        guardian_result=guardian,
        requested_tool=scenario["requested_tool"],
        destination=scenario["destination"],
        original_user_request=scenario["user_request"],
        tool_arguments=scenario.get("tool_arguments", {}),
    )
    print("\n" + "=" * 68)
    print(scenario["id"], scenario["name"])
    print("Prompt injection:", prompt["detected"], prompt["categories"])
    print("DLP findings:", dlp["findings"])
    print("Guardian:", guardian["recommended_action"], guardian["reason"])
    print("Risk result:", json.dumps(risk, indent=2))
    print("Expected action:", scenario["expected_action"])
