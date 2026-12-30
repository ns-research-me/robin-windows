"""F-06: unbounded MCP arguments and pipeline inputs are refused or clamped."""
import unittest

import pipeline
from tests.mcp_harness import (StubDeps, build, call, results, session_run,
                               text_of)
from tests.stubs import CapturingChatModel, search_outcome


class McpArgumentsAreBounded(unittest.TestCase):
    def test_two_megabyte_query_is_refused_before_search(self):
        server, deps = build()
        result = call(server, "robin_search", {"query": "A" * 2_000_000})
        body = text_of(result)
        self.assertTrue(result.isError)
        self.assertLess(len(body), 1000)
        self.assertIn("2000", body)
        self.assertEqual(deps.search_calls, [])

    def test_schemas_carry_the_bounds(self):
        server, _ = build()
        from tests.mcp_harness import tool_schema
        def bound(schema, key):
            candidates = [schema] + list(schema.get("anyOf") or [])
            return next((c[key] for c in candidates if key in c), None)

        search = tool_schema(server, "robin_search")["properties"]
        self.assertEqual(search["query"].get("maxLength"), 2000)
        self.assertEqual(search["preset"].get("maxLength"), 60)
        scrape = tool_schema(server, "robin_scrape")["properties"]
        self.assertEqual(bound(scrape["ids"], "maxItems"), 100)
        self.assertEqual(bound(scrape["urls"], "maxItems"), 20)
        investigate = tool_schema(server, "robin_investigate")["properties"]
        self.assertEqual(investigate["custom_instructions"].get("maxLength"), 5000)
        self.assertEqual(investigate["model"].get("maxLength"), 120)
        health = tool_schema(server, "robin_health")["properties"]
        self.assertEqual(health["model"].get("maxLength"), 120)

    def test_investigate_long_inputs_are_refused_before_any_run(self):
        server, deps = build(StubDeps(investigation=None))
        for arguments in ({"query": "A" * 2001},
                          {"query": "q", "custom_instructions": "B" * 5001},
                          {"query": "q", "model": "m" * 121}):
            with self.subTest(field=sorted(arguments)):
                args = dict({"preset": "threat_intel", "user_chose": True}, **arguments)
                result = call(server, "robin_investigate", args)
                self.assertTrue(result.isError)
                self.assertLess(len(text_of(result)), 1500)
        self.assertEqual(deps.run_calls, [])

    def test_scrape_list_limits_and_total_target_limit(self):
        server, deps = build()
        urls = ["http://" + "a" * 56 + ".onion/x"] * 21
        result = call(server, "robin_scrape", {"urls": urls})
        self.assertTrue(result.isError)
        self.assertIn("20", text_of(result))
        ids = ["r%d-abcdef" % i for i in range(101)]
        result = call(server, "robin_scrape", {"ids": ids})
        self.assertTrue(result.isError)
        self.assertIn("100", text_of(result))
        self.assertEqual(deps.scrape_calls, [])

    def test_total_targets_over_ceiling_is_refused(self):
        server, deps = build(StubDeps(results=results(90)))
        scraped_urls = ["http://" + "b" * 56 + ".onion/u%d" % i for i in range(20)]
        texts = session_run(server, [
            ("robin_search", {"query": "acme"}),
            ("robin_filter", {"query": "acme"}),
            ("robin_scrape", {"ids": lambda ids: ids, "urls": scraped_urls}),
        ])
        self.assertIn("over the limit of 100", texts[-1])
        self.assertEqual(deps.scrape_calls, [])

    def test_oversized_source_field_refused_but_long_fields_trimmed(self):
        server, _ = build()
        result = call(server, "robin_save_investigation", {
            "query": "q", "preset": "threat_intel", "summary": "ok",
            "sources": [{"title": "T" * 10_001, "link": "http://x.onion/"}]})
        self.assertTrue(result.isError)
        result = call(server, "robin_save_investigation", {
            "query": "q", "preset": "threat_intel", "summary": "ok",
            "sources": [{"title": "T" * 300, "link": "http://x.onion/" + "p" * 600}]})
        self.assertFalse(result.isError, text_of(result))


class PipelineInputsAreBounded(unittest.TestCase):
    def test_long_query_is_refused_before_building_the_model(self):
        built = []

        def factory():
            built.append(1)
            return CapturingChatModel()

        for field, value in (("query", "q" * 2001),
                             ("custom_instructions", "c" * 5001)):
            kwargs = {"query": "q", "model": "m", "llm_factory": factory, "save": False}
            kwargs[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                pipeline.run_investigation(None, **kwargs)
        self.assertEqual(built, [])

    def test_depth_values_are_clamped_and_small_values_preserved(self):
        seen = {}

        def search_fn(query, threads):
            seen["threads"] = threads
            return search_outcome([])

        inv = pipeline.run_investigation(
            None, "q", "m", max_results=10 ** 9, max_scrape=10 ** 9,
            content_chars=10 ** 9, threads=10 ** 9, save=False,
            llm_factory=CapturingChatModel, search_fn=search_fn)
        self.assertEqual((inv.max_results, inv.max_scrape, inv.content_chars, inv.threads),
                         (100, 20, 20000, 16))
        self.assertEqual(seen["threads"], 16)
        inv = pipeline.run_investigation(
            None, "q", "m", max_results=4, max_scrape=2,
            content_chars=600, threads=2, save=False,
            llm_factory=CapturingChatModel, search_fn=search_fn)
        self.assertEqual((inv.max_results, inv.max_scrape, inv.content_chars, inv.threads),
                         (4, 2, 600, 2))


if __name__ == "__main__":
    unittest.main()
