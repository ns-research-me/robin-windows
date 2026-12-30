"""F-02: the Streamlit UI is closed by default in the container and bounded in its inputs."""
import os
import unittest
from pathlib import Path
from unittest import mock

from streamlit.testing.v1 import AppTest

import llm_utils
import model_registry

ROOT = Path(__file__).resolve().parent.parent
UI = str(ROOT / "ui.py")


def _run_ui():
    return AppTest.from_file(UI, default_timeout=60).run()


def _offline():
    return (
        mock.patch.object(llm_utils, "get_model_choices", lambda cfg: ["stub-model"]),
        mock.patch.object(llm_utils, "get_model_display_names",
                          lambda keys, cfg: {k: "[openai] " + k for k in keys}),
        mock.patch.object(model_registry, "configured_providers", lambda cfg: []),
    )


class TokenGate(unittest.TestCase):
    def test_set_token_blocks_everything_until_the_right_token_is_entered(self):
        patches = _offline()
        with patches[0], patches[1], patches[2], \
                mock.patch.dict(os.environ, {"ROBIN_UI_TOKEN": "s3cret-token"}):
            at = _run_ui()
            self.assertEqual([t.value for t in at.title], ["Robin — access token required"])
            self.assertEqual(len(at.selectbox), 0, "a selector rendered before unlock")
            at.text_input[0].set_value("wrong")
            at.button[0].click().run()
            self.assertIn("Invalid access token.", [e.value for e in at.error])
            self.assertEqual(len(at.selectbox), 0)
            at.text_input[0].set_value("s3cret-token")
            at.button[0].click().run()
            self.assertEqual([t.value for t in at.title], ["Robin"])
            self.assertGreaterEqual(len(at.selectbox), 1)
            self.assertEqual([str(e.value) for e in at.exception], [])

    def test_no_token_keeps_the_localhost_windows_experience(self):
        patches = _offline()
        with patches[0], patches[1], patches[2], \
                mock.patch.dict(os.environ, {"ROBIN_UI_TOKEN": ""}):
            at = _run_ui()
            self.assertEqual([t.value for t in at.title], ["Robin"])
            self.assertGreaterEqual(len(at.selectbox), 1)


class DeploymentDefaults(unittest.TestCase):
    def test_container_ui_generates_and_exports_a_token_before_streamlit(self):
        text = (ROOT / "entrypoint.sh").read_text(encoding="utf-8")
        ui_mode = text[text.index("A published Streamlit UI"):]
        self.assertIn("secrets.token_urlsafe", ui_mode)
        self.assertLess(ui_mode.index('export ROBIN_UI_TOKEN'),
                        ui_mode.index("exec streamlit run ui.py"))
        self.assertIn("ROBIN_UI_ALLOW_UNAUTHENTICATED", ui_mode)
        self.assertIn("WARNING", ui_mode)

    def test_ui_inputs_and_caches_are_bounded(self):
        source = (ROOT / "ui.py").read_text(encoding="utf-8")
        self.assertEqual(source.count("max_entries=64"), 2)
        for widget in ("max_chars=2000", "max_chars=5000", "max_chars=500", "max_chars=200"):
            self.assertIn(widget, source, widget)


if __name__ == "__main__":
    unittest.main()
