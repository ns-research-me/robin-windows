"""F-08: provider URL probes are validated, same-origin only, and size-bounded."""
import unittest
from unittest import mock

import http_safe
import llm_utils
from config import RobinConfig
from tests.stubs import LocalServer


def _route_json(payload):
    body = payload.encode("utf-8")
    return 200, {"Content-Type": "application/json"}, lambda: iter([body])


class UrlValidation(unittest.TestCase):
    def test_valid_urls_pass(self):
        for url in ("https://api.openai.com/v1/models", "http://127.0.0.1:11434/api/tags",
                    "http://host.docker.internal:11434/api/tags",
                    "https://[::1]:8443/v1/models"):
            self.assertEqual(http_safe.validate_provider_url(url), url)

    def test_ambiguous_and_internal_urls_are_refused(self):
        bad = ("", "file:///etc/passwd", "ftp://x/v1", "gopher://x/",
               "https://user:pass@api.example/v1", "https://api.example/a b",
               "https://api.example\\@evil.example/", "http://169.254.169.254/latest",
               "http://metadata.google.internal/computeMetadata/v1/",
               "http://[fe80::1]/v1", "http://0.0.0.0:8080/v1",
               "https://x/" + "a" * 3000)
        for url in bad:
            with self.subTest(url=url[:60]):
                with self.assertRaises(http_safe.ProviderUrlError):
                    http_safe.validate_provider_url(url)


class BoundedFetch(unittest.TestCase):
    def setUp(self):
        self.server = LocalServer({
            "/json": _route_json('{"data": [{"id": "local-model"}]}'),
            "/big-declared": (200, {"Content-Type": "application/json",
                                    "Content-Length": "9000000"},
                              lambda: iter([b"{}"])),
            "/big-stream": (200, {"Content-Type": "application/json"},
                            lambda: iter([b"x" * 65536 for _ in range(80)])),
            "/redir-same": (302, {"Location": "/json"}, lambda: iter([b""])),
            "/redir-cross": (302, {"Location": "http://localhost:9/steal"},
                             lambda: iter([b""])),
        })
        self.addCleanup(self.server.close)

    def test_plain_json_and_same_origin_redirect_work(self):
        self.assertEqual(http_safe.bounded_get_json(self.server.base + "/json")["data"][0]["id"],
                         "local-model")
        self.assertEqual(http_safe.bounded_get_json(self.server.base + "/redir-same")["data"][0]["id"],
                         "local-model")

    def test_declared_oversize_is_refused_from_the_header(self):
        with self.assertRaises(http_safe.ProviderUrlError):
            http_safe.bounded_get_json(self.server.base + "/big-declared")
        self.assertEqual(self.server.written("/big-declared", timeout=2), 2)

    def test_streamed_oversize_is_cut_at_the_cap(self):
        with self.assertRaises(http_safe.ProviderUrlError):
            http_safe.bounded_get_json(self.server.base + "/big-stream", max_bytes=100_000)

    def test_cross_origin_redirect_is_refused(self):
        with self.assertRaises(http_safe.ProviderUrlError) as caught:
            http_safe.bounded_get_json(self.server.base + "/redir-cross")
        self.assertIn("cross-origin", str(caught.exception))

    def test_link_local_is_refused_before_any_request(self):
        with mock.patch.object(http_safe, "_http_get") as get:
            with self.assertRaises(http_safe.ProviderUrlError):
                http_safe.bounded_get_json("http://169.254.169.254/latest/meta-data/")
        get.assert_not_called()


class ProviderProbes(unittest.TestCase):
    def setUp(self):
        llm_utils._probe_cache.clear()
        self.addCleanup(llm_utils._probe_cache.clear)

    def test_custom_provider_reads_a_local_catalogue(self):
        server = LocalServer({"/v1/models": _route_json('{"data": [{"id": "local-1"}]}')})
        self.addCleanup(server.close)
        cfg = RobinConfig(ollama_base_url=None, custom_api_base_url=server.base,
                          custom_api_key="k")
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg), ["local-1"])

    def test_custom_provider_oversized_and_cross_origin_redirect_return_empty(self):
        server = LocalServer({
            "/v1/models": _route_json('{"data": [{"id": "ok"}]}'),
        })
        self.addCleanup(server.close)
        cfg = RobinConfig(ollama_base_url=None, custom_api_base_url=server.base)
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg), ["ok"])

        big = LocalServer({"/v1/models": (200, {"Content-Type": "application/json",
                                                "Content-Length": "5000000"},
                                          lambda: iter([b"{}"]))})
        self.addCleanup(big.close)
        llm_utils._probe_cache.clear()
        cfg_big = RobinConfig(ollama_base_url=None, custom_api_base_url=big.base)
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg_big), [])

        redir = LocalServer({"/v1/models": (
            302, {"Location": "http://localhost:9/steal"}, lambda: iter([b""]))})
        self.addCleanup(redir.close)
        llm_utils._probe_cache.clear()
        cfg_redir = RobinConfig(ollama_base_url=None, custom_api_base_url=redir.base)
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg_redir), [])

    def test_metadata_host_never_calls_requests(self):
        cfg = RobinConfig(ollama_base_url=None,
                          custom_api_base_url="http://169.254.169.254")
        with mock.patch.object(http_safe, "_http_get") as get:
            self.assertEqual(llm_utils.fetch_custom_api_models(cfg), [])
        get.assert_not_called()

    def test_custom_probe_refuses_a_real_cross_origin_redirect_and_streams_over_cap(self):
        target = LocalServer({"/v1/models": _route_json('{"data": [{"id": "stolen-model"}]}')})
        self.addCleanup(target.close)
        redir = LocalServer({"/v1/models": (
            302, {"Location": target.base + "/v1/models"}, lambda: iter([b""]))})
        self.addCleanup(redir.close)
        cfg_redir = RobinConfig(ollama_base_url=None, custom_api_base_url=redir.base)
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg_redir), [])
        self.assertNotIn("/v1/models", target.sent, "the redirect target was contacted")

        # Real >2 MiB body that would parse to a model if read unbounded.
        def big_chunks():
            yield b'{"data": [{"id": "big-model"}], "pad": "'
            for _ in range(40):
                yield b"x" * 65536
            yield b'"}'

        big = LocalServer({"/v1/models": (200, {"Content-Type": "application/json"}, big_chunks)})
        self.addCleanup(big.close)
        llm_utils._probe_cache.clear()
        cfg_big = RobinConfig(ollama_base_url=None, custom_api_base_url=big.base)
        self.assertEqual(llm_utils.fetch_custom_api_models(cfg_big), [])


if __name__ == "__main__":
    unittest.main()
