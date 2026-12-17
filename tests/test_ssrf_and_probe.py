#!/usr/bin/env python3
"""
Offline Unit & SSRF Defense Tests for TopGEOClaim GEO Signal Probe (MIT License).
All tests use fictional reserved domains (example.com / example.test) and local
in-process mocks only. Zero real business data, zero network calls.
"""

from __future__ import annotations

import io
import json
import socket
import time
import unittest
from unittest.mock import patch

import geo_probe
import geo_probe_mcp.mcp_server as mcp_srv


class FakeResponse:
    def __init__(self, status: int, location: str = "", body: bytes = b"") -> None:
        self.status = status
        self._location = location
        self._buf = io.BytesIO(body)

    def getheader(self, name: str, default: str | None = None) -> str | None:
        if name.lower() == "location":
            return self._location or default
        if name.lower() == "content-type":
            return "text/html"
        return default

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)


class SSRFAndValidationTests(unittest.TestCase):
    def test_rejects_loopback_private_cgnat_multicast_and_non_global_literals(self) -> None:
        for bad_url in (
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://198.18.0.1/",
            "http://224.0.0.1/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:100.64.0.1]/",
            "http://localhost/",
            "file:///etc/passwd",
            "ftp://example.com/",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    geo_probe.resolve_and_validate_url(bad_url)

    def test_rejects_domain_resolving_to_private_or_cgnat_ipv4_or_ipv6(self) -> None:
        cases = [
            ("private.example.test", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 80))]),
            ("cgnat.example.test", [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.10.20", 80))]),
            ("linklocal.example.test", [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 80, 0, 0))]),
            ("mapped-cgnat.example.test", [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:100.64.0.5", 80, 0, 0))]),
        ]
        for host, fake_dns in cases:
            with self.subTest(host=host):
                with patch("socket.getaddrinfo", return_value=fake_dns):
                    with self.assertRaises(ValueError):
                        geo_probe.resolve_and_validate_url(f"http://{host}/")

    def test_blocks_redirect_to_loopback_127_0_0_1(self) -> None:
        """Hop 1 resolves to public IP (93.184.216.34) and returns 302 -> http://127.0.0.1/admin."""
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

        class MockPinnedHTTPConn:
            def __init__(self, pinned_ip: str, port: int, timeout: float, deadline: float | None = None) -> None:
                self.pinned_ip = pinned_ip
                self.timeout = timeout
                self.sock = None

            def request(self, method: str, path: str, headers: dict) -> None:
                pass

            def getresponse(self) -> FakeResponse:
                return FakeResponse(302, location="http://127.0.0.1/admin?token=leaked")

            def close(self) -> None:
                pass

        with patch("socket.getaddrinfo", return_value=public_dns), patch.object(
            geo_probe, "_PinnedHTTPConnection", MockPinnedHTTPConn
        ):
            res = geo_probe.fetch_url("http://redirect.example.test/?secret=top", raise_on_ssrf=False)
            self.assertFalse(res["ok"])
            self.assertIn("not allowed", res["error"])
            self.assertNotIn("leaked", res["final_url"])
            self.assertNotIn("secret", res["final_url"])

            with self.assertRaises(ValueError):
                geo_probe.fetch_url("http://redirect.example.test/", raise_on_ssrf=True)

    def test_enforces_max_bytes_cap(self) -> None:
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        oversized = b"A" * 1024

        class MockLargeConn:
            def __init__(self, pinned_ip: str, port: int, timeout: float, deadline: float | None = None) -> None:
                self.timeout = timeout
                self.sock = None

            def request(self, method: str, path: str, headers: dict) -> None:
                pass

            def getresponse(self) -> FakeResponse:
                return FakeResponse(200, body=oversized)

            def close(self) -> None:
                pass

        with patch("socket.getaddrinfo", return_value=public_dns), patch.object(
            geo_probe, "_PinnedHTTPConnection", MockLargeConn
        ):
            res = geo_probe.fetch_url("http://large.example.test/", max_bytes=128)
            self.assertTrue(res["ok"])
            self.assertTrue(res["truncated"])
            self.assertEqual(len(res["body"]), 128)

    def test_strips_query_userinfo_and_malformed_port_in_all_error_paths(self) -> None:
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=public_dns):
            info = geo_probe.resolve_and_validate_url("https://example.test/page?token=secret123#frag")
            self.assertEqual(info["path"], "/page")
            self.assertEqual(info["url"], "https://example.test/page")
            self.assertNotIn("secret123", info["url"])

        # Malformed port + userinfo must NEVER leak userinfo in sanitize_url, timeout, or rejection
        malformed = "https://alice:fake_marker_99@example.test:badport/path?k=secret#f"
        self.assertEqual(geo_probe.sanitize_url(malformed), geo_probe.INVALID_URL_PLACEHOLDER)

        expired = time.monotonic() - 0.1
        res_timeout = geo_probe.fetch_url(malformed, deadline=expired)
        self.assertFalse(res_timeout["ok"])
        self.assertEqual(res_timeout["final_url"], geo_probe.INVALID_URL_PLACEHOLDER)
        self.assertNotIn("fake_marker_99", json.dumps(res_timeout))
        self.assertNotIn("alice", json.dumps(res_timeout))

        res_reject = geo_probe.fetch_url(malformed, raise_on_ssrf=False)
        self.assertFalse(res_reject["ok"])
        self.assertEqual(res_reject["final_url"], geo_probe.INVALID_URL_PLACEHOLDER)
        self.assertNotIn("fake_marker_99", json.dumps(res_reject))
        self.assertNotIn("alice", json.dumps(res_reject))

        # Direct error message sanitizer must strip userinfo and query/fragment
        sanitized_err = geo_probe._sanitize_error_message(
            RuntimeError("failed https://alice:fake_marker_99@example.test/p?tok=1#h")
        )
        self.assertNotIn("fake_marker_99", sanitized_err)
        self.assertNotIn("alice", sanitized_err)
        self.assertNotIn("tok=1", sanitized_err)

    def test_slow_dns_aborts_at_deadline_without_calling_connect(self) -> None:
        """Slow blocking DNS must stop at deadline and NEVER invoke socket.create_connection."""
        connect_called = False

        def slow_dns(*args, **kwargs):
            time.sleep(0.5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]

        def fail_connect(*args, **kwargs):
            nonlocal connect_called
            connect_called = True
            raise AssertionError("create_connection should not be called after deadline expiry")

        start = time.monotonic()
        with patch("socket.getaddrinfo", side_effect=slow_dns), patch(
            "socket.create_connection", side_effect=fail_connect
        ):
            res = geo_probe.fetch_url(
                "http://slow-dns.example.test/?secret=hide",
                deadline=start + 0.12,
            )
        elapsed = time.monotonic() - start
        self.assertFalse(res["ok"])
        self.assertFalse(connect_called)
        self.assertIn("Total time budget exceeded", res["error"])
        self.assertEqual(res["final_url"], "http://slow-dns.example.test/")
        self.assertLess(elapsed, 0.35)

    def test_preparation_delay_crossing_deadline_blocks_http_and_https_connect(self) -> None:
        """If preparation crosses deadline right before connect(), create_connection must be 0 calls for HTTP & HTTPS."""
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        for scheme in ("http", "https"):
            with self.subTest(scheme=scheme):
                connect_calls = 0

                def fail_connect(*args, **kwargs):
                    nonlocal connect_calls
                    connect_calls += 1
                    raise AssertionError("create_connection must not be called when deadline expired")

                orig_http = geo_probe._PinnedHTTPConnection
                orig_https = geo_probe._PinnedHTTPSConnection

                class SlowPrepHTTP(orig_http):
                    def __init__(self, *args, **kwargs) -> None:
                        super().__init__(*args, **kwargs)
                        time.sleep(0.18)

                class SlowPrepHTTPS(orig_https):
                    def __init__(self, *args, **kwargs) -> None:
                        super().__init__(*args, **kwargs)
                        time.sleep(0.18)

                with patch("socket.getaddrinfo", return_value=public_dns), patch(
                    "socket.create_connection", side_effect=fail_connect
                ), patch.object(geo_probe, "_PinnedHTTPConnection", SlowPrepHTTP), patch.object(
                    geo_probe, "_PinnedHTTPSConnection", SlowPrepHTTPS
                ):
                    res = geo_probe.fetch_url(
                        f"{scheme}://prep-delay.example.test/",
                        deadline=time.monotonic() + 0.08,
                    )
                self.assertFalse(res["ok"])
                self.assertEqual(connect_calls, 0)
                self.assertIn("Total time budget exceeded", res["error"])

    def test_deadline_enforced_during_chunked_read(self) -> None:
        public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80))]
        clock = {"now": 50.0}

        class ChunkedSlowResp(FakeResponse):
            def __init__(self) -> None:
                super().__init__(200)
                self._reads = 0

            def read(self, n: int = -1) -> bytes:
                self._reads += 1
                clock["now"] += 15.0  # Exceeds 60s deadline on second chunk
                return b"B" * min(n, 64)

        class MockChunkConn:
            def __init__(self, pinned_ip: str, port: int, timeout: float, deadline: float | None = None) -> None:
                self.timeout = timeout
                self.sock = None

            def request(self, method: str, path: str, headers: dict) -> None:
                pass

            def getresponse(self) -> FakeResponse:
                return ChunkedSlowResp()

            def close(self) -> None:
                pass

        with patch.object(geo_probe.time, "monotonic", side_effect=lambda: clock["now"]), patch(
            "socket.getaddrinfo", return_value=public_dns
        ), patch.object(geo_probe, "_PinnedHTTPConnection", MockChunkConn):
            res = geo_probe.fetch_url("http://chunk.example.test/", deadline=60.0)
        self.assertFalse(res["ok"])
        self.assertIn("Total time budget exceeded", res["error"])

    def test_mcp_oversized_line_and_empty_lines_do_not_drop_subsequent_messages(self) -> None:
        oversized_line = (b"x" * (mcp_srv.MAX_LINE_BYTES + 1500)) + b"\n"
        blank_lines = b"\n\r\n"
        valid_1 = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/list"}).encode("utf-8") + b"\n"
        valid_2 = json.dumps({"jsonrpc": "2.0", "id": 8, "method": "initialize"}).encode("utf-8") + b"\n"
        stream = io.BytesIO(blank_lines + oversized_line + blank_lines + valid_1 + blank_lines + valid_2)

        captured: list[dict] = []
        with patch.object(mcp_srv, "send_response", side_effect=captured.append):
            rc = mcp_srv.run_stdio(stream)

        self.assertEqual(rc, 0)
        # 1 error for oversized line + 2 valid responses (blank lines ignored, server does not exit)
        self.assertEqual(len(captured), 3)
        self.assertEqual(captured[0]["error"]["code"], -32600)
        self.assertEqual(captured[1]["id"], 7)
        self.assertEqual(captured[1]["result"]["tools"][0]["name"], "inspect_geo_signals")
        self.assertEqual(captured[2]["id"], 8)
        self.assertEqual(captured[2]["result"]["serverInfo"]["name"], "topgeoclaim-geo-probe")


class RobotsGroupingTests(unittest.TestCase):
    def test_consecutive_user_agent_lines_share_rules(self) -> None:
        text = "User-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\n"
        self.assertEqual(geo_probe.parse_robots_blocks(text), ["GPTBot", "ClaudeBot"])

    def test_named_group_overrides_wildcard(self) -> None:
        text = "User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\nAllow: /\n"
        blocked = geo_probe.parse_robots_blocks(text)
        self.assertNotIn("GPTBot", blocked)
        self.assertIn("ClaudeBot", blocked)

    def test_partial_disallow_is_not_a_block(self) -> None:
        text = "User-agent: *\nDisallow: /private/\n"
        self.assertEqual(geo_probe.parse_robots_blocks(text), [])


class LlmsTextTests(unittest.TestCase):
    TEXT = "# Example site\n\nA plain summary of the pages."

    def result(self, body: str, content_type: str, status: int = 200) -> dict:
        return {"ok": status == 200, "status": status, "content_type": content_type, "body": body}

    def test_accepts_plain_text_and_markdown(self) -> None:
        for media in ("text/plain", "text/markdown; charset=utf-8"):
            self.assertTrue(geo_probe.has_llms_text(self.result("\ufeff" + self.TEXT, media)))

    def test_rejects_html_error_page_served_with_200(self) -> None:
        page = "<!DOCTYPE html><html><body>Page not found</body></html>"
        self.assertFalse(geo_probe.has_llms_text(self.result(page, "text/html")))
        self.assertFalse(geo_probe.has_llms_text(self.result(page, "text/plain")))

    def test_rejects_short_body_and_other_status(self) -> None:
        self.assertFalse(geo_probe.has_llms_text(self.result("too short", "text/plain")))
        self.assertFalse(geo_probe.has_llms_text(self.result(self.TEXT, "text/plain", 404)))


if __name__ == "__main__":
    unittest.main()
