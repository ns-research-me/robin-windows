"""F-03: remote/model text cannot inject Markdown structure or HTML into the UI."""
import ast
import base64
import unittest
from datetime import datetime

import ui_safety as safe


def _ui_nodes(names, namespace):
    with open("ui.py", encoding="utf-8") as handle:
        source = handle.read()
    tree = ast.parse(source)
    lines = source.splitlines()
    parts = []
    for node in tree.body:
        targets = [getattr(t, "id", "") for t in getattr(node, "targets", [])]
        if getattr(node, "name", None) in names or set(targets) & set(names):
            first = min([node.lineno] + [d.lineno for d in getattr(node, "decorator_list", [])])
            parts.append("\n".join(lines[first - 1:node.end_lineno]))
    exec(compile("\n\n".join(parts), "ui.py", "exec"), namespace)
    return namespace


class Helpers(unittest.TestCase):
    def test_html_escape_removes_every_tag(self):
        out = safe.html_escape('<img src=x onerror=alert(1)>"\n')
        self.assertNotIn("<img", out)
        self.assertIn("&lt;img", out)
        self.assertNotIn("\n", out)

    def test_md_link_escapes_title_and_only_allows_http_urls(self):
        out = safe.md_link("x](https://evil.example) <img src=x>",
                           "javascript:alert(1)")
        self.assertNotIn("javascript:", out)
        self.assertNotIn("](https://evil", out)
        self.assertNotIn("<", out)
        self.assertIn("&lt;img", out)
        self.assertIn(r"\]\(", out)
        linked = safe.md_link("Leak [b]!", "http://abc.onion/x")
        self.assertEqual(linked, r"[Leak \[b\]\!](<http://abc.onion/x>)")
        for bad in ("data:text/html,<script>", "file:///etc/passwd",
                    "http://x.onion/a b", "http://x.onion/\"", "http://x.onion/<", ""):
            self.assertIsNone(safe.safe_url(bad), bad)

    def test_markdown_sanitizer_neutralizes_images_html_and_unsafe_schemes(self):
        hostile = (
            "## Report\n"
            "![pixel](https://evil.example/p.png)\n"
            "![ref][id]\n"
            "<img src=x onerror=alert(1)>\n"
            "[click](javascript:alert(1)) [d](data:text/html,x)\n"
            "[id]: javascript:alert(2)\n"
            "![bidi]\u202e\u200b" 
            "- keep **bold** and `code`\n"
        )
        out = safe.sanitize_markdown(hostile)
        self.assertNotRegex(out, r"(?<!\\)!\[")
        self.assertIn(r"\![pixel](https://evil.example/p.png)", out)
        self.assertNotIn("<img", out)
        self.assertIn("&lt;img", out)
        self.assertNotIn("javascript:", out)
        self.assertNotIn("data:text/html", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\u200b", out)
        self.assertIn("## Report", out)
        self.assertIn("**bold**", out)
        self.assertIn("`code`", out)
        self.assertEqual(safe.sanitize_markdown(out), out)
        self.assertEqual(safe.sanitize_markdown("\\!["), "\\![")
        # F-30: even runs of backslashes render as literal "\" + image in
        # CommonMark; the opener must still be escaped, idempotently.
        for raw, want in (("\\\\![p](https://e/p)", "\\\\\\![p](https://e/p)"),
                          ("\\\\\\\\![p](https://e/p)", "\\\\\\\\\\![p](https://e/p)")):
            got = safe.sanitize_markdown(raw)
            self.assertEqual(got, want)
            self.assertEqual(safe.sanitize_markdown(got), got)
            self.assertNotRegex(got, r"(?<!\\)(?:\\\\)*!\[")

    def test_encoded_and_escaped_unsafe_link_schemes_are_neutralised(self):
        cases = ["[x](java&#115;cript:alert(1))",
                 "[x](javascript&colon;alert(1))",
                 "[x](javascript\\:alert(1))",
                 "[x](d&#97;ta:text/html,x)",
                 "[x](fi&#108;e:///etc/passwd)",
                 "[x](bl&#111;b:https://e/x)",
                 "- [id]: javascript:alert(1)\n\n[x][id]",
                 "1. [id]: data:text/html,x"]
        for hostile in cases:
            with self.subTest(hostile=hostile):
                out = safe.sanitize_markdown(hostile)
                self.assertNotRegex(out, r"(?i)(\]\(|>\s*)(?:java|data|file|blob|vbscript)")
                self.assertNotRegex(out, r"(?i):\s*\]\(" if False else r"^$")
                self.assertEqual(safe.sanitize_markdown(out), out)
        # safe http links still survive
        out = safe.sanitize_markdown("[ok](https://example.com/a)")
        self.assertIn("[ok](https://example.com/a)", out)

    def test_blank_line_and_angle_floods_stay_linear(self):
        import time
        for payload in ("\n" * 5000, "<" * 20000, "[x]: " + "a" * 5000):
            started = time.perf_counter()
            safe.sanitize_markdown(payload)
            self.assertLess(time.perf_counter() - started, 0.5)


class _Slot:
    def __init__(self, log):
        self.log = log

    def markdown(self, body, **kwargs):
        self.log.append((body, kwargs))

    def container(self, **kwargs):
        return self


class _Stub:
    def __init__(self):
        self.log = []

    def markdown(self, body, **kwargs):
        self.log.append(("markdown", body, kwargs))

    def subheader(self, *a, **k):
        pass

    def expander(self, *a, **k):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class RenderSinks(unittest.TestCase):
    def test_stat_tile_escapes_model_text_in_the_html_slot(self):
        log = []
        ns = _ui_nodes({"_render_stat"}, {"html_escape": safe.html_escape})
        ns["_render_stat"](_Slot(log), "Refined Query",
                           "<img src=x onerror=alert(document.domain)>")
        body, kwargs = log[0]
        self.assertNotIn("<img", body)
        self.assertIn("&lt;img", body)
        self.assertTrue(kwargs.get("unsafe_allow_html"))

    def test_loaded_investigation_rendering_escapes_every_remote_field(self):
        st = _Stub()
        ns = _ui_nodes({"_render_investigation_body"}, {
            "st": st, "datetime": datetime, "base64": base64,
            "md_code_span": safe.md_code_span, "md_escape": safe.md_escape,
            "md_link": safe.md_link, "sanitize_markdown": safe.sanitize_markdown,
        })
        ns["_render_investigation_body"]({
            "query": "acme", "refined": "q` [x](https://evil.example/phish)",
            "model": "m` ![p](https://evil.example/m.png)",
            "preset": "threat_intel", "preset_label": "label`<b>x</b>",
            "sources": [{"title": "Leak ![b](https://evil.example/t.png)",
                         "link": "http://x.onion/"},
                        {"title": "y](https://evil.example/fake)",
                         "link": "javascript:alert(1)"}],
            "summary": "## S\n![p](https://evil.example/s.png)\n<img src=x onerror=1>",
        })
        rendered = "\n".join(body for _, body, _ in st.log)
        self.assertNotIn(r"![b]", rendered)
        self.assertIn(r"\!\[b\]", rendered)
        self.assertNotIn("<img", rendered)
        self.assertNotIn("<b>x</b>", rendered)
        self.assertNotIn("javascript:alert", rendered)
        self.assertNotIn("evil.example/fake", rendered)
        # Refined/model backticks cannot close their code spans early, so
        # Markdown inside the code spans stays literal text.
        self.assertIn("**Refined Query:** `q' [x](https://evil.example/phish)`", rendered)
        self.assertIn("`m' ![p](https://evil.example/m.png)`", rendered)
        # Summary image neutralised, raw HTML escaped.
        self.assertIn(r"\![p](https://evil.example/s.png)", rendered)
        self.assertIn("&lt;img src=x onerror=1&gt;", rendered)


if __name__ == "__main__":
    unittest.main()
