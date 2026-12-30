"""State/event matrices for session memory and the investigation lifecycle (Rounds 4/11)."""
import tempfile
from pathlib import Path
import unittest

import mcp_server
import pipeline
from tests.mcp_harness import StubDeps, build, call, connect, results, run, text_of
from tests.stubs import CapturingChatModel, search_outcome


class SearchMemoryMatrix(unittest.TestCase):
    def setUp(self):
        self.memory = mcp_server._SearchMemory()

    def test_lookup_before_any_search_is_no_search(self):
        self.assertEqual(self.memory.lookup("r1-abcdef"), (None, "no_search"))

    def test_full_lifecycle_and_superseded_unknown_ids(self):
        entries = self.memory.replace([{"title": "t1", "link": "http://a.onion/"},
                                       {"title": "t2", "link": "http://b.onion/"}])
        ids = [e["id"] for e in entries]
        self.assertEqual(len(set(ids)), 2)
        self.assertIsNone(self.memory.filtered)
        self.assertEqual(self.memory.lookup(ids[0])[0]["title"], "t1")
        self.memory.mark_filtered([ids[0]], self.memory.tag)
        self.assertEqual(self.memory.filtered, {ids[0]})
        self.assertEqual(self.memory.lookup("r99-zzzzzz")[1], "unknown")
        # stale tag filter result is ignored
        self.memory.mark_filtered([ids[1]], "oldtag")
        self.assertEqual(self.memory.filtered, {ids[0]})
        # a new search resets filtered/scraped and marks the previous tag superseded
        self.memory.replace([{"title": "t3", "link": "http://c.onion/"}])
        self.assertIsNone(self.memory.filtered)
        self.assertEqual(self.memory.lookup(ids[0])[1], "superseded")
        self.assertEqual(self.memory.lookup("r7-zzzzzz")[1], "unknown")


class _RaisingStage(CapturingChatModel):
    """Raises on the model call for one prompt marker."""
    marker: str = "Search Query Expert"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        if self.marker in str(messages[0].content):
            raise RuntimeError("stage model failed")
        return super()._generate(messages, stop, run_manager, **kwargs)


def _run(**overrides):
    kwargs = dict(
        query="acme", model="m", save=False, llm_factory=CapturingChatModel,
        search_fn=lambda q, t: search_outcome([{"title": "Acme lease", "link": "http://a.onion/"}]),
        scrape_fn=lambda sel, t, c: {"http://a.onion/": "page body"},
    )
    kwargs.update(overrides)
    return pipeline.run_investigation(None, **kwargs)


class InvestigationLifecycleMatrix(unittest.TestCase):
    def test_every_stage_failure_is_reported_with_its_stage_or_contained(self):
        with self.assertRaises(pipeline.PipelineError) as caught:
            _run(llm_factory=lambda: (_ for _ in ()).throw(RuntimeError("no model")))
        self.assertEqual(caught.exception.stage, "load_llm")
        for marker, stage in (("Search Query Expert", "refine"),
                              ("Search Result Analyst", "filter"),
                              ("SEARCH QUERIES", "pivots")):
            # refine/filter fail hard; pivots is a convenience and must not fail the run
            def factory(marker=marker):
                return _RaisingStage(marker=marker)
            if stage == "pivots":
                inv = _run(llm_factory=factory)
                self.assertEqual(inv.status, pipeline.STATUS_OK)
                self.assertEqual(inv.pivots, [])
            else:
                with self.assertRaises(pipeline.PipelineError) as caught:
                    _run(llm_factory=factory)
                self.assertEqual(caught.exception.stage, stage)
        with self.assertRaises(pipeline.PipelineError) as caught:
            _run(search_fn=lambda q, t: (_ for _ in ()).throw(RuntimeError("search down")))
        self.assertEqual(caught.exception.stage, "search")
        with self.assertRaises(pipeline.PipelineError) as caught:
            _run(scrape_fn=lambda sel, t, c: (_ for _ in ()).throw(RuntimeError("scrape down")))
        self.assertEqual(caught.exception.stage, "scrape")
        with self.assertRaises(pipeline.PipelineError) as caught:
            _run(llm_factory=lambda: _RaisingStage(marker="STRICT GROUNDING"))
        self.assertEqual(caught.exception.stage, "summarize")

    def test_early_stop_statuses_are_reachable_and_distinct(self):
        inv = _run(search_fn=lambda q, t: search_outcome(
            [], engines_answered=0, engines_empty=0, engines_failed=16))
        self.assertEqual(inv.status, pipeline.STATUS_ENGINES_UNREACHABLE)
        inv = _run(search_fn=lambda q, t: search_outcome([], engines_answered=3, engines_empty=3, engines_failed=0))
        self.assertEqual(inv.status, pipeline.STATUS_NO_RESULTS)

        def empty_filter_factory():
            class EmptyFilter(CapturingChatModel):
                def _generate(self, messages, stop=None, run_manager=None, **kw):
                    from langchain_core.messages import AIMessage
                    from langchain_core.outputs import ChatGeneration, ChatResult
                    if "Search Result Analyst" in str(messages[0].content):
                        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=""))])
                    return super()._generate(messages, stop, run_manager, **kw)
            return EmptyFilter()

        inv = _run(llm_factory=empty_filter_factory)
        self.assertEqual(inv.status, pipeline.STATUS_NOTHING_RELEVANT)
        inv = _run(scrape_fn=lambda sel, t, c: {})
        self.assertEqual(inv.status, pipeline.STATUS_NOTHING_READABLE)

    def test_save_success_and_save_failure_both_return_the_investigation(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = _run(save=True, investigations_dir=tmp)
            self.assertEqual(inv.status, pipeline.STATUS_OK)
            self.assertIsNotNone(inv.saved_as)
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "not-a-dir"
            blocker.write_text("x")
            inv = _run(save=True, investigations_dir=str(blocker / "robin"))
        self.assertEqual(inv.status, pipeline.STATUS_OK)
        self.assertIsNone(inv.saved_as)


class McpLifecycleMatrix(unittest.TestCase):
    def test_initialize_listings_calls_and_shutdown(self):
        server, deps = build(StubDeps(investigation=None))
        async def body():
            async with connect(server) as session:
                tools = {t.name for t in (await session.list_tools()).tools}
                prompts = {p.name for p in (await session.list_prompts()).prompts}
                resources = (await session.list_resources()).resources
                health = text_of(await session.call_tool("robin_health", {}))
                models = text_of(await session.call_tool("robin_list_models", {}))
                saved = text_of(await session.call_tool("robin_save_investigation", {
                    "query": "q", "preset": "threat_intel", "summary": "ok"}))
                listed = text_of(await session.call_tool("robin_list_investigations", {}))
                return tools, prompts, resources, health, models, saved, listed
        tools, prompts, resources, health, models, saved, listed = run(body)
        self.assertEqual(tools, set(mcp_server.TOOL_NAMES))
        self.assertTrue({"robin_investigation", "robin_refine", "robin_filter",
                         "robin_followup"}.issubset(prompts))
        self.assertEqual(len(prompts), 8)  # 4 workflow prompts + 4 preset prompts
        self.assertIn("status: ok", health)
        self.assertIn("models available", models)
        self.assertIn("saved as:", saved)
        self.assertIn("saved, newest first", listed)


if __name__ == "__main__":
    unittest.main()
