"""F-07: hostile engines and runaway model replies cannot flood results or prompts."""
import threading
import time
import unittest
from unittest import mock

import llm
import scrape
import search
from tests.mcp_harness import StubDeps, build, call, result_ids, results, text_of
from tests.stubs import (CapturingChatModel, FakeResponse, RecordingSession,
                         engine_records, quiet_logger, record_sessions)


def _onion_host(i):
    return "http://" + ("a" * 50) + ("%06d" % i) + ".onion/x"


class EngineFloodsAreCapped(unittest.TestCase):
    def test_merged_results_are_capped_and_counted(self):
        per_engine = [[{"title": "Listing %d-%d" % (e, i), "link": _onion_host(e * 1000 + i)}
                       for i in range(200)] for e in range(len(search.DEFAULT_SEARCH_ENGINES))]
        with mock.patch.object(search, "fetch_search_results_detailed",
                               engine_records(per_engine)):
            detailed = search.get_search_results_detailed("acme", max_workers=4)
        self.assertEqual(len(detailed["results"]), search.MAX_SEARCH_RESULTS)
        self.assertGreater(detailed["stats"]["results_capped"], 0)
        self.assertEqual(detailed["stats"]["results_kept"], search.MAX_SEARCH_RESULTS)

    def test_one_engine_page_with_hundreds_of_anchors_yields_at_most_the_engine_cap(self):
        anchors = "".join('<a href="%s">Leak listing %d</a>' % (_onion_host(i), i)
                          for i in range(400))
        record_sessions(self, default_response=FakeResponse(
            body="<html><body>%s</body></html>" % anchors))
        quiet_logger(self, "scrape")
        record = search.fetch_search_results_detailed(search.DEFAULT_SEARCH_ENGINES[0], "acme")
        self.assertEqual(record["status"], search.ENGINE_OK)
        self.assertEqual(len(record["links"]), search.MAX_RESULTS_PER_ENGINE)
        self.assertEqual(record["results"], search.MAX_RESULTS_PER_ENGINE)

    def test_mcp_search_session_never_holds_more_than_the_ceiling(self):
        server, _ = build(StubDeps(results=results(2000)))
        body = text_of(call(server, "robin_search", {"query": "acme"}))
        self.assertEqual(len(result_ids(body)), search.MAX_SEARCH_RESULTS)
        self.assertIn("max_results=all", body)


class _FixedReply(CapturingChatModel):
    """Answers the filter stage with a fixed payload; other stages behave normally."""
    reply_text: str = "1"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        system = str(messages[0].content) if messages else ""
        from langchain_core.messages import AIMessage
        from langchain_core.outputs import ChatGeneration, ChatResult
        from tests.stubs import RECEIVED
        RECEIVED.append([str(m.content) for m in messages])
        if "Search Result Analyst" in system:
            reply = self.reply_text
        else:
            reply = "1"
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=reply))])


class ModelReplyExplosionIsBounded(unittest.TestCase):
    def test_huge_range_filled_reply_finishes_fast_and_selects_at_most_limit(self):
        many = [{"title": "T%d" % i, "link": _onion_host(i)} for i in range(300)]
        model = _FixedReply(reply_text=("1-300 " * 100_000))
        started = time.perf_counter()
        selected, reply = llm.filter_results_detailed(model, "acme", many, limit=300)
        elapsed = time.perf_counter() - started
        self.assertEqual(len(selected), 300)
        self.assertLess(elapsed, 1.5)

    def test_small_limit_stops_at_the_first_unique_indices_in_order(self):
        many = [{"title": "T%d" % i, "link": _onion_host(i)} for i in range(50)]
        selected, _ = llm.filter_results_detailed(
            _FixedReply(reply_text="2, 2, 1, 7, 9, " + "3 " * 5000), "acme", many, limit=2)
        self.assertEqual([r["title"] for r in selected], ["T1", "T0"])
        selected, _ = llm.filter_results_detailed(
            _FixedReply(reply_text="x " * 5 + "1-50"), "acme", many, limit=3)
        self.assertEqual([r["title"] for r in selected], ["T0", "T1", "T2"])


if __name__ == "__main__":
    unittest.main()
