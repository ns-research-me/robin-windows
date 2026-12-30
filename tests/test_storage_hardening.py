"""F-11: saved investigations are written atomically and loaded defensively."""
import ast
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import mcp_server
import prompts
import store


def _ui_helper(name, namespace):
    source = Path("ui.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    lines = source.splitlines()
    parts = []
    for node in tree.body:
        if getattr(node, "name", None) == name:
            parts.append("\n".join(lines[node.lineno - 1:node.end_lineno]))
    exec(compile("\n\n".join(parts), "ui.py", "exec"), namespace)
    return namespace


class LoadingIsBoundedAndTolerant(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_oversized_corrupt_and_non_utf8_files_are_skipped_while_good_ones_load(self):
        good = self.dir / "investigation_20260101_000000.json"
        good.write_text(json.dumps({"query": "acme", "summary": "ok"}), encoding="utf-8")
        (self.dir / "investigation_20260101_000001.json").write_bytes(b"\xff\xfe\x00not-utf8")
        (self.dir / "investigation_20260101_000002.json").write_text("{broken", encoding="utf-8")
        (self.dir / "investigation_20260101_000003.json").write_text("[1,2]", encoding="utf-8")
        (self.dir / "investigation_20260101_000004.json").write_text("", encoding="utf-8")
        (self.dir / "investigation_20260101_000005.json").write_text(
            json.dumps({"query": "big", "pad": "x" * (store.MAX_INVESTIGATION_FILE_BYTES + 100)}),
            encoding="utf-8")
        loaded = store.load_investigations(self.dir)
        self.assertEqual([record["query"] for record in loaded], ["acme"])
        self.assertIsNone(mcp_server._read_saved_investigation(
            self.dir, "investigation_20260101_000005.json"))
        self.assertIsNone(mcp_server._read_saved_investigation(
            self.dir, "investigation_20260101_000001.json"))
        self.assertIsNotNone(mcp_server._read_saved_investigation(
            self.dir, "investigation_20260101_000000.json"))


class AtomicWrites(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_a_crash_during_write_leaves_no_partial_investigation_file(self):
        with mock.patch.object(store.os, "fsync", side_effect=OSError("disk gone")):
            result = store.save_investigation({"query": "acme", "summary": "x"},
                                              investigations_dir=self.dir)
        self.assertIsNone(result.get("saved_as"))
        self.assertEqual(list(self.dir.glob("investigation_*.json")), [])
        self.assertEqual(list(self.dir.glob(".investigation_*.tmp")), [])

    def test_normal_save_is_complete_and_leaves_no_temp_file(self):
        saved = store.save_investigation({"query": "acme", "summary": "report"},
                                         investigations_dir=self.dir)
        name = saved["saved_as"]
        self.assertRegex(name, r"^investigation_\d{8}_\d{6}\.json$")
        self.assertEqual(json.loads((self.dir / name).read_text(encoding="utf-8"))["summary"],
                         "report")
        self.assertEqual(list(self.dir.glob(".investigation_*.tmp")), [])

    def test_concurrent_saves_get_distinct_complete_files(self):
        barrier = threading.Barrier(8)

        def save(i):
            barrier.wait()
            record = {"query": "q%d" % i, "summary": "s" * 1000}
            return store.save_investigation(record, investigations_dir=self.dir)

        with ThreadPoolExecutor(max_workers=8) as pool:
            names = [future.result()["saved_as"] for future in
                     [pool.submit(save, i) for i in range(8)]]
        self.assertEqual(len(set(names)), 8)
        loaded = store.load_investigations(self.dir)
        self.assertEqual(len(loaded), 8)
        self.assertEqual({r["query"] for r in loaded}, {"q%d" % i for i in range(8)})
        self.assertEqual(list(self.dir.glob(".investigation_*.tmp")), [])


class SavedRecordNormalisation(unittest.TestCase):
    def test_hostile_saved_shapes_are_normalised_without_raising(self):
        ns = _ui_helper("_saved_investigation_state", {"PRESETS": prompts.PRESETS})
        preset_options = {label: key for key, (label, _desc) in prompts.PRESETS.items()}
        hostile = {
            "query": ["not", "text"], "refined_query": 7, "model": None,
            "preset": "🔍 Dark Web Threat Intel", "preset_key": ["unhashable"],
            "sources": [{"title": "t", "link": "http://x.onion"}, "not a dict", 3],
            "summary": {"nested": True},
            "results_count": -5, "content_chars": "8000", "max_scrape": 10 ** 12,
            "timestamp": b"bytes", "pivots": ["ok"] + [str(i) for i in range(10)] + [5],
        }
        state, pivots = ns["_saved_investigation_state"](hostile, preset_options)
        self.assertEqual(state["query"], "")
        self.assertEqual(state["refined"], "")
        self.assertEqual(state["model"], "")
        self.assertEqual(state["preset"], "threat_intel")
        self.assertEqual(state["sources"], [{"title": "t", "link": "http://x.onion"}])
        self.assertEqual(state["summary"], "")
        self.assertEqual(state["results_count"], 1)
        self.assertIsNone(state["content_chars"])
        self.assertIsNone(state["max_scrape"])
        self.assertEqual(state["timestamp"], "")
        self.assertEqual(len(pivots), 5)
        self.assertTrue(all(isinstance(p, str) for p in pivots))
        for not_a_dict in (None, [], "text", 42):
            state, pivots = ns["_saved_investigation_state"](not_a_dict, preset_options)
            self.assertEqual(state["preset"], "threat_intel")
            self.assertEqual(pivots, [])


if __name__ == "__main__":
    unittest.main()
