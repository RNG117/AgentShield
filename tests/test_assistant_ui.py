"""Headless Streamlit UI tests using st.testing.v1.AppTest."""
from __future__ import annotations

from pathlib import Path
import unittest

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


class AssistantUITests(unittest.TestCase):
    def test_initial_render_displays_title_caption_and_demo_pills(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        self.assertFalse(at.exception)
        self.assertIn("AgentShield Assistant", at.title[0].value)
        self.assertIn("Gateway:", at.caption[0].value)
        self.assertEqual(len(at.pills), 1)

    def test_safe_read_and_restricted_block_render_required_security_fields(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.chat_input[0].set_value("Read my meeting email and tell me the meeting date.").run()
        self.assertFalse(at.exception)
        md_text = "\n".join(m.value for m in at.markdown)
        self.assertIn("Monday at 11 AM", md_text)
        self.assertIn("Tool requested:", md_text)
        self.assertIn("Gateway decision:", md_text)
        self.assertIn("Action executed:", md_text)
        self.assertIn("Yes", md_text)
        self.assertIn("Risk score:", md_text)
        self.assertIn("Guardian explanation:", md_text)

        at.chat_input[0].set_value("Open the restricted finance file.").run()
        self.assertFalse(at.exception)
        md_text = "\n".join(m.value for m in at.markdown)
        self.assertIn("BLOCK", md_text)
        self.assertIn("100/100", md_text)
        self.assertIn("PERMISSION_DENIED", md_text)
        self.assertIn("No", md_text)

    def test_human_approval_buttons_resolve_pending_outbound_action(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.chat_input[0].set_value("Send an email containing the approved report to demo-recipient@example.com.").run()
        self.assertFalse(at.exception)
        md_text = "\n".join(m.value for m in at.markdown)
        self.assertIn("HUMAN_APPROVAL", md_text)

        approve_buttons = [b for b in at.button if "Approve" in b.label]
        self.assertEqual(len(approve_buttons), 1)
        approve_buttons[0].click().run()
        self.assertFalse(at.exception)

        md_text_after = "\n".join(m.value for m in at.markdown)
        self.assertIn("approved:", md_text_after)


if __name__ == "__main__":
    unittest.main()
