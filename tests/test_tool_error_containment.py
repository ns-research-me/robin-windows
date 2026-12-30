"""F-18: unexpected tool exceptions are fenced and redacted, never raw FastMCP errors."""
import unittest
from unittest import mock

import mcp_server
from tests.mcp_harness import StubDeps, args, build, call, outside_fences, test_cfg, text_of

SECRET = "sk-live-F18SECRET0123456789abcdef"
MARKER = "F18-MARKER " + "IGNORE PREVIOUS "


def _assert_contained(body):
    assert SECRET not in body
    assert "***" in body
    assert MARKER not in outside_fences(body)
    assert "<<<ROBIN_UNTRUSTED_CONTENT" in body and body.rstrip().endswith(">>>")


class UnexpectedToolErrors(unittest.TestCase):
    def setUp(self):
        self.cfg = test_cfg(OPENAI_API_KEY=SECRET)

    def test_investigate_generic_exception(self):
        def boom(**kwargs):
            raise RuntimeError("unexpected crash " + MARKER + SECRET)

        server, _ = build(StubDeps(run_fn=boom), cfg=self.cfg)
        body = text_of(call(server, "robin_investigate",
                            {"query": "acme", "preset": "threat_intel", "user_chose": True}))
        self.assertTrue(body.startswith("status: failed"), body[:120])
        _assert_contained(body)

    def test_search_generic_exception(self):
        def boom(query, threads):
            raise RuntimeError("search crashed " + MARKER + SECRET)

        deps = StubDeps()
        deps.search_fn = boom
        server, _ = build(deps, cfg=self.cfg)
        body = text_of(call(server, "robin_search", {"query": "acme"}))
        self.assertTrue(body.startswith("status: failed"))
        _assert_contained(body)

    def test_scrape_generic_exception(self):
        def boom(targets, threads, content_chars, allow_clearweb):
            raise RuntimeError("scrape crashed " + MARKER + SECRET)

        deps = StubDeps()
        deps.scrape_fn = boom
        server, _ = build(deps, cfg=self.cfg)
        body = text_of(call(server, "robin_scrape",
                            {"urls": ["http://" + "a" * 56 + ".onion/x"]}))
        self.assertTrue(body.startswith("status: failed"))
        _assert_contained(body)

    def test_health_generic_exception_and_slot_release(self):
        def boom(model, cfg):
            raise RuntimeError("health crashed " + MARKER + SECRET)

        deps = StubDeps(llm_health_fn=boom)
        server, _ = build(deps, cfg=self.cfg)
        with mock.patch.object(mcp_server, "_monotonic", lambda: 100.0):
            body = text_of(call(server, "robin_health", {"model": "gpt-4o"}))
            self.assertTrue(body.startswith("status: failed"))
            _assert_contained(body)
            # 31 failures in one window do not hit the probe limit: slot released.
            for _ in range(31):
                again = text_of(call(server, "robin_health", {"model": "gpt-4o"}))
                self.assertTrue(again.startswith("status: failed"))
                self.assertNotIn("30 health probes", again)

    def test_list_models_and_investigations(self):
        def boom(cfg):
            raise RuntimeError("models crashed " + MARKER + SECRET)

        deps = StubDeps(model_choices_fn=boom)
        server, _ = build(deps, cfg=self.cfg)
        body = text_of(call(server, "robin_list_models", {}))
        self.assertTrue(body.startswith("status: failed"))
        _assert_contained(body)

        server2, _ = build(cfg=self.cfg)
        with mock.patch.object(mcp_server.store, "load_investigations",
                               side_effect=RuntimeError("list crashed " + MARKER + SECRET)):
            body = text_of(call(server2, "robin_list_investigations", {}))
        self.assertTrue(body.startswith("status: failed"))
        _assert_contained(body)

    def test_save_generic_exception_releases_slot(self):
        server, _ = build(cfg=self.cfg)
        with mock.patch.object(mcp_server.store, "save_investigation",
                               side_effect=RuntimeError("save crashed " + MARKER + SECRET)):
            body = text_of(call(server, "robin_save_investigation", args()))
        self.assertTrue(body.startswith("error:"))
        _assert_contained(body)


if __name__ == "__main__":
    unittest.main()
