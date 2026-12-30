"""F-09: a runaway MCP host cannot loop expensive tools without bound."""
import unittest
from unittest import mock

import mcp_server
import pipeline
from tests.mcp_harness import (StubDeps, an_investigation, build, connect, run,
                               text_of, test_cfg)

ARGS = {"query": "acme breach", "preset": "threat_intel", "user_chose": True}


def _many(server, tool, arguments, count):
    async def body():
        texts = []
        async with connect(server) as session:
            for _ in range(count):
                texts.append(text_of(await session.call_tool(tool, arguments)))
            return texts
    return run(body)


class InvestigationAllowance(unittest.TestCase):
    def test_21st_investigation_in_the_window_is_refused_and_time_reopens_it(self):
        clock = {"now": 1000.0}
        deps = StubDeps(investigation=an_investigation())
        server, _ = build(deps)
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            async def body():
                replies = []
                async with connect(server) as session:
                    for _ in range(20):
                        replies.append(text_of(await session.call_tool(
                            "robin_investigate", ARGS)))
                    over = text_of(await session.call_tool("robin_investigate", ARGS))
                    clock["now"] += mcp_server.TOOL_WINDOW_SECONDS + 1
                    after = text_of(await session.call_tool("robin_investigate", ARGS))
                return replies, over, after
            replies, over, after = run(body)
        self.assertTrue(all(r.startswith("status: ok") for r in replies), replies[-1][:120])
        self.assertIn("limit", over)
        self.assertIn("20 investigations", over)
        self.assertTrue(after.startswith("status: ok"))
        self.assertEqual(len(deps.run_calls), 21)

    def test_failed_runs_and_missing_domain_hand_the_slot_back(self):
        clock = {"now": 500.0}
        deps = StubDeps()

        def failing_run(**kwargs):
            raise pipeline.PipelineError("search", RuntimeError("tor died"))

        deps.run_fn = failing_run
        server, _ = build(deps, cfg=test_cfg(domain_chosen=True))
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            texts = _many(server, "robin_investigate", ARGS, 25)
        self.assertEqual(len(texts), 25)
        self.assertTrue(all(t.startswith("status: failed") for t in texts), texts[-1][:120])
        self.assertFalse(any("investigations in the last 10 minutes" in t for t in texts))

        # No preset chosen and no elicitation capability: needs_domain, slot back.
        deps2 = StubDeps(investigation=an_investigation())
        server2, _ = build(deps2, cfg=test_cfg(domain_chosen=False))
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            texts = _many(server2, "robin_investigate", {"query": "acme"}, 25)
        self.assertTrue(all("needs_domain" in t or "no research domain" in t for t in texts))
        self.assertEqual(deps2.run_calls, [])


class HealthProbeAllowance(unittest.TestCase):
    def test_model_probes_are_capped_per_session(self):
        clock = {"now": 2000.0}
        deps = StubDeps()
        server, _ = build(deps)
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            texts = _many(server, "robin_health", {"model": "gpt-4o"}, 31)
            clock["now"] += mcp_server.TOOL_WINDOW_SECONDS + 1
            later = _many(server, "robin_health", {"model": "gpt-4o"}, 1)[0]
        self.assertTrue(all(t.startswith("status: ok") for t in texts[:30]))
        self.assertIn("limit", texts[30])
        self.assertIn("30 health probes", texts[30])
        self.assertTrue(later.startswith("status: ok"))

    def test_cheap_health_calls_are_free_and_unprobed_engine_pings_release(self):
        clock = {"now": 3000.0}
        deps = StubDeps(tor_up=False)
        server, _ = build(deps, engines_fn=lambda: [{"name": "Ahmia", "status": "up"}])
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            plain = _many(server, "robin_health", {}, 45)
            down = _many(server, "robin_health", {"check_engines": True}, 40)
        self.assertTrue(all(t.startswith("status: ok") for t in plain))
        self.assertTrue(all(t.startswith("status: ok") for t in down))
        self.assertFalse(any("limit" in t for t in down))
        deps.tor_up = True
        with mock.patch.object(mcp_server, "_monotonic", lambda: clock["now"]):
            up = _many(server, "robin_health", {"check_engines": True}, 31)
        self.assertTrue(all(t.startswith("status: ok") for t in up[:30]))
        self.assertIn("limit", up[30])


if __name__ == "__main__":
    unittest.main()
