"""F-10: reproducible image inputs, clean build context, quiet production config."""
import re
import unittest
from pathlib import Path

from tests.test_packaging import excluded_by_dockerignore

ROOT = Path(__file__).resolve().parent.parent


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


class ImageInputs(unittest.TestCase):
    def test_base_image_is_pinned_by_digest(self):
        dockerfile = read("Dockerfile")
        match = re.search(r"(?m)^FROM\s+(\S+?)@sha256:([0-9a-f]{64})\s+AS\s+builder\s*$", dockerfile)
        self.assertIsNotNone(match, "FROM is not digest-pinned")
        self.assertEqual(match.group(1), "python:3.11-slim-bookworm")
        self.assertIn("pip install --no-cache-dir -r requirements.txt", dockerfile)
        self.assertIn("PIP_NO_CACHE_DIR=1", dockerfile)

    def test_every_requirement_is_exactly_pinned(self):
        lines = [line.strip() for line in read("requirements.txt").splitlines()
                 if line.strip() and not line.strip().startswith("#")]
        self.assertGreaterEqual(len(lines), 17)
        for line in lines:
            with self.subTest(requirement=line):
                self.assertRegex(line, r"^[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9_.-]*$")

    def test_build_context_excludes_host_artefacts_but_keeps_runtime_needs(self):
        for path in (".venv/Lib/x.py", "tor/tor.exe", "tor-data/state", "tor-notices.log",
                     "server.log", ".hypothesis/examples/x", ".pytest_cache/x",
                     "tests/test_mcp_tools.py", ".env", "investigations/a.json"):
            with self.subTest(excluded=path):
                self.assertTrue(excluded_by_dockerignore(path), path)
        for path in (".env.example", "ui.py", ".github/assets/robin_logo.png", "models.json"):
            with self.subTest(included=path):
                self.assertFalse(excluded_by_dockerignore(path), path)

    def test_streamlit_production_config_is_quiet(self):
        config = read(".streamlit/config.toml")
        self.assertRegex(config, r"(?m)^runOnSave\s*=\s*false\s*$")
        self.assertRegex(config, r"(?m)^gatherUsageStats\s*=\s*false\s*$")


if __name__ == "__main__":
    unittest.main()
