# TopGEOClaim GEO Signal Probe

A lightweight, zero-dependency, MIT-licensed tool that inspects **observable public technical readability signals** on any public website (such as `robots.txt` AI crawler rules, `llms.txt`, `sitemap.xml`, meta tags, and JSON-LD structured data).

Built to plug cleanly into workflow automation tools, MCP-compatible AI assistants, and signal-based research pipelines.

> **Scope & Compliance Notice:** This tool reports observable public webpage metadata only. It does **not** guarantee AI search rankings, placement, or citation outcomes. `technical_readiness_score` is a rule count, not a ranking or citation prediction.

## Quick Start (Python 3.10+, No External Dependencies)

```bash
python geo_probe.py https://example.com --pretty
```

Run the included unit and SSRF defense tests:

```bash
python -B -m unittest discover -s tests -v
```

## Included Ecosystem Shells

| Folder / File | Ecosystem | What It Does |
|---|---|---|
| `geo_probe.py` | CLI / Python | Standalone public-URL inspector with global-unicast pinned-IP SSRF guard, per-hop redirect check, deadline-bounded DNS/fetch budget (default 20s), 256 KiB cap, and query-string stripping across normal & error outputs |
| `pyproject.toml` | Python packaging | Zero-dependency packaging manifest (`geo-probe` and `geo-probe-mcp` entry points) |
| `geo_probe_mcp/mcp_server.py` + `geo_probe_mcp/server.json` | MCP (local stdio) | Read-only stdio MCP server exposing `inspect_geo_signals` (64 KiB max physical line in UTF-8 bytes; oversized lines are drained to newline with a single error) |
| `n8n/tgc-geo-signal-workflow.json` | n8n Creator Hub | Importable workflow template restricted to **manually allowlisted public `https://` origins only** (`Validate Trusted Origin` pre-flight node -> Homepage & `/llms.txt` -> Merge -> Signal summary) |
| `dify/tgc-geo-signal-workflow.yml` | Dify | Minimal importable DSL workflow restricted to **manually allowlisted public `https://` origins only** (Start node `select` allowlist -> Homepage & `/llms.txt` HTTP status codes) |
| `examples/outbound-signal-adapter.py` | Compatible outbound tools | Neutral signal adapter returning structured JSON gaps for fictional `example.com` testing |
| `tests/test_ssrf_and_probe.py` | Test suite | Offline tests for CGNAT/private/IPv6/redirect SSRF blocking, DNS & read deadline enforcement, error-path query stripping, and MCP oversized-line draining |

## Security & Network Boundaries (By Component)

### 1. Python CLI & Local MCP Server (`geo_probe.py` / `geo_probe_mcp/`)
- **Outbound requests:** Sends read-only HTTP/HTTPS GET requests directly from your machine to the user-specified public target URL (and allowed public redirects). No telemetry or data is sent to TopGEOClaim.
- **Global-unicast-only SSRF guard:** Resolves DNS once per hop and allows only globally routable unicast IPs, explicitly rejecting private, loopback, link-local, multicast, CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), NAT64, reserved, and IPv4-mapped IPv6 addresses.
- **Pinned-IP + per-hop redirects:** Connects directly to the validated IP (preserving `Host` and TLS SNI/certificate checks) and re-validates every redirect hop (max 5 hops).
- **Total wall-clock time & size budgets:** Per-request timeout (default 8s, max 15s), total wall-clock deadline across DNS resolution, redirects, response headers, and chunked body reads (default 20s, max 60s), and 256 KiB response body cap. In Python stdlib, blocking OS `getaddrinfo` runs in a daemon helper thread that is abandoned on deadline expiry so the caller stops waiting and never opens a connection.
- **Query-string stripping:** Strips URL query strings, fragments, and embedded credentials before requesting and across all normal and error outputs. Do not pass private or authenticated links.
- **MCP stdio framing:** Reads stdin in UTF-8 bytes up to 64 KiB per physical line; oversized lines are drained through `\n`, emit one JSON-RPC `-32600` error, and do not corrupt subsequent messages.

### 2. Native Workflow Templates (`n8n/` and `dify/`)
- **Manually allowlisted trusted public origins only:** Both templates restrict outbound requests to explicit manual allowlists (`https://example.com` by default; edit the allowlist node/options manually for your own trusted public sites).
- Native n8n and Dify HTTP Request nodes execute on the host platform and do **not** inherit `geo_probe.py`'s pinned-IP DNS guard or socket-level 256 KiB download cap (n8n disables redirects and slices responses in JS; host platform limits still govern network fetch).
- Never wire arbitrary or untrusted external URLs into these native templates; for untrusted URLs, invoke `geo_probe.py` directly.

## Privacy & License
- All examples and tests use reserved fictional domains (`example.com`, `example.test`).
- Links to [app.topgeoclaim.com](https://app.topgeoclaim.com) for optional full public checks.
- MIT License. See [LICENSE](LICENSE).
