"""F-04: provider errors pass through redaction at every boundary that shows or logs them."""
import ast
import logging
import unittest
from types import SimpleNamespace

import httpx
import openai
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

import llm
import mcp_server
import pipeline
from config import redact_secrets
from tests.mcp_harness import StubDeps, build, call, test_cfg, text_of
from tests.stubs import CapturingChatModel

SECRET = "sk-live-LEAKCHECK0123456789abcdef"


def _ui_function(name, namespace):
    with open("ui.py", encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    lines = source.splitlines()
    parts = []
    for node in tree.body:
        targets = [getattr(t, "id", "") for t in getattr(node, "targets", [])]
        if getattr(node, "name", None) == name or name in targets:
            first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
            parts.append("\n".join(lines[first - 1:node.end_lineno]))
    exec(compile("\n\n".join(parts), "ui.py", "exec"), namespace)
    return namespace


class RedactionForms(unittest.TestCase):
    def test_short_encoded_generic_and_url_forms_are_removed(self):
        cfg = test_cfg(OPENAI_API_KEY="shortkey", CUSTOM_API_KEY="p@ss word/1")
        text = ("shortkey p%40ss+word%2F1 https://user:hunter2@host.example/v1 "
                "AIza" + "A" * 30 + " Bearer abcdefghijklmnop gsk_" + "B" * 24
                + " api_key=zzzzzzzzzz token: \"yyyyyyyy\" sk-live-LEAKCHECK0123456789")
        safe = redact_secrets(text, cfg)
        for leak in ("shortkey", "p%40ss", "p@ss", "hunter2", "AIza" + "A" * 30,
                     "abcdefghijklmnop", "gsk_" + "B" * 24, "zzzzzzzzzz", "yyyyyyyy",
                     "sk-live-LEAKCHECK0123456789"):
            self.assertNotIn(leak, safe)

    def test_ordinary_words_survive(self):
        self.assertEqual(redact_secrets("task-management failed; bearer of bad news"),
                         "task-management failed; bearer of bad news")

    def test_differential_redaction_edges(self):
        from urllib.parse import quote
        cfg = test_cfg(OPENAI_API_KEY="p@ss/word=1", CUSTOM_API_KEY="**")
        # multi-@ userinfo leaves no password tail
        safe = redact_secrets("https://user:hunter2@tail@host.example/x", cfg)
        self.assertNotIn("hunter2", safe)
        self.assertNotIn("tail@host", safe)
        self.assertIn("https://***@host.example/x", safe)
        # single-quoted key='value'
        self.assertNotIn("abcdefgh1234", redact_secrets("token='abcdefgh1234'", cfg))
        # lower-case percent-encoded configured secret, and fully lowercased
        lower = quote("p@ss/word=1", safe="").lower()
        self.assertNotIn(lower, redact_secrets("err " + lower, cfg))
        cfg2 = test_cfg(CUSTOM_API_KEY="p@ss/word-Family-42")
        full_lower = quote("p@ss/word-Family-42", safe="").lower()
        self.assertNotIn(full_lower, redact_secrets("key=" + full_lower, cfg2))
        # stars-only secret is redacted idempotently without growing
        once = redact_secrets("error ** here", cfg)
        self.assertNotIn("**", once)
        self.assertEqual(redact_secrets(once, cfg), once)


class BoundaryLeaks(unittest.TestCase):
    def test_mcp_investigate_failure_reply_redacts_provider_error(self):
        def failing_run(**kwargs):
            raise pipeline.PipelineError(
                "refine", RuntimeError("401 inc key " + SECRET))

        cfg = test_cfg(OPENAI_API_KEY=SECRET)
        server, _ = build(StubDeps(run_fn=failing_run), cfg=cfg)
        body = text_of(call(server, "robin_investigate",
                            {"query": "acme", "preset": "threat_intel", "user_chose": True}))
        self.assertNotIn(SECRET, body)
        self.assertIn("***", body)

    def test_mcp_health_reply_redacts_a_probe_that_forgot(self):
        cfg = test_cfg(OPENAI_API_KEY=SECRET)
        server, _ = build(StubDeps(llm_health={
            "status": "down", "latency_ms": 3, "provider": "OpenAI",
            "error": "429 key " + SECRET}), cfg=cfg)
        body = text_of(call(server, "robin_health", {"model": "gpt-4o"}))
        self.assertNotIn(SECRET, body)

    def test_rate_limit_log_redacts(self):
        calls = []

        class Leaky(CapturingChatModel):
            def _generate(self, messages, stop=None, run_manager=None, **kwargs):
                calls.append(1)
                if len(calls) == 1:
                    raise openai.RateLimitError(
                        "429 key " + SECRET + " slow down", body=None,
                        response=httpx.Response(429, request=httpx.Request("POST", "http://x")))
                return ChatResult(generations=[ChatGeneration(message=AIMessage(content="1"))])

        seen = []

        class Capture(logging.Handler):
            def emit(self, record):
                seen.append(record.getMessage())

        logger = logging.getLogger()
        handler = Capture()
        logger.addHandler(handler)
        try:
            llm.filter_results(Leaky(), "q", [{"title": "a", "link": "http://a.onion"}], limit=1)
        finally:
            logger.removeHandler(handler)
        self.assertTrue(seen)
        self.assertFalse(any(SECRET in line for line in seen))
        self.assertTrue(any("***" in line for line in seen))

    def test_ui_pipeline_error_banner_redacts(self):
        shown = []
        ui = _ui_function("_render_pipeline_error", {
            "st": SimpleNamespace(error=shown.append, stop=lambda: None)})
        error = RuntimeError("401 Incorrect API key provided: " + SECRET)
        error.status_code = 401
        ui["_render_pipeline_error"]("refine the query", error,
                                     test_cfg(OPENAI_API_KEY=SECRET))
        self.assertEqual(len(shown), 1)
        self.assertNotIn(SECRET, shown[0])
        self.assertIn("***", shown[0])


if __name__ == "__main__":
    unittest.main()
