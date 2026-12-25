# Unreleased

- Add offline APAC leaderboard and domain lookup pages generated from the checked-in snapshot.
- Add APAC benchmarks, linked SVG badges, scheduled artifacts, welcome automation and contribution guides.
- Restrict benchmark redirects to the original HTTPS host. Initialize TLS only when an HTTPS connection is needed.

# Changes in wave1-package-v6 (from v5)

Addressed all CTO security retest findings (`retest-v5-v3/review-wave1-v5.md`):

1. **Safe placeholder fallback on malformed URLs & userinfo redaction (`geo_probe.py`):**
   - `sanitize_url()` now validates `parsed.hostname` and `parsed.port` and rebuilds the display URL strictly without `netloc` userinfo; on any parse failure (such as `user:pass@host:badport`), it returns fixed placeholder `<invalid-url>` instead of echoing raw input.
   - `_sanitize_error_message()` now strips URL userinfo (`scheme://user:pass@` and `user:pass@`) in addition to query strings and fragments.
   - `resolve_and_validate_url()` catches invalid port values and raises a clean `ValueError("Invalid URL port.")`.
2. **Strict deadline re-check inside `_PinnedHTTPConnection.connect()` and `_PinnedHTTPSConnection.connect()` (`geo_probe.py`):**
   - Passed `deadline` directly into both pinned connection classes and re-checked remaining budget immediately before `conn.request()`, before `socket.create_connection()`, before TLS `wrap_socket()`, and after handshake, closing the socket and aborting on expiry.
   - Preparation delays crossing the deadline now yield zero `socket.create_connection` calls for both HTTP and HTTPS.
3. **MCP empty-line vs EOF handling (`geo_probe_mcp/mcp_server.py`):**
   - `read_bounded_line()` now returns `(None, False)` on EOF and `(b"", False)` on empty physical lines so blank lines are skipped instead of terminating the stdio loop.
4. **Expanded offline regression tests (`tests/test_ssrf_and_probe.py`):**
   - Added tests for malformed-port + userinfo redaction across `sanitize_url`, timeout, rejection, and `_sanitize_error_message`; preparation-delay deadline abort for both HTTP & HTTPS (0 connect calls); and MCP blank-line + oversized-line recovery.
