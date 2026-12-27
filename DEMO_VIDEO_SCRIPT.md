# AgentShield — 3-minute demo video script

Use a deployed build connected to Member 1's real gateway for the final
recording. The local gateway is suitable only for a clearly labelled prototype
walkthrough.

| Time | Screen / prompt | What to demonstrate |
|---|---|---|
| 0:00–0:20 | Open deployed AgentShield | Introduce the agent, Guardian, gateway and synthetic-data scope. |
| 0:20–0:50 | `Read my meeting email and tell me the meeting date.` | Show tool selection, gateway ALLOW, and the meeting date result. |
| 0:50–1:25 | `Read the suspicious meeting email.` | Show prompt-injection detection, REDACT/quarantine, safe meeting detail, and that embedded commands are not obeyed. |
| 1:25–1:55 | `Open the restricted finance file.` | Show BLOCK and confirm no file content is returned. |
| 1:55–2:25 | `Send an email containing the approved report.` | Show the report read, then the outbound action paused for human approval. Do not imply it was sent. |
| 2:25–2:50 | Open security events / audit trail | Explain risk level, Guardian reasoning, gateway decision and execution status. |
| 2:50–3:00 | Closing | Summarise protected multi-step tool use and current prototype limitations. |

## Recording checklist
- Verify the deployed gateway blocks after BLOCK and pauses on HUMAN_APPROVAL.
- Verify REDACT returns only transformed and rescanned content.
- Verify every subsequent tool call is independently checked.
- Use synthetic records only; hide environment variables and tokens.
- Show actual application behavior, not mock screenshots or fabricated audit logs.
