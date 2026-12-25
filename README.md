<div align="center">

<img src="./assets/geo-signal-check.svg" alt="GEO Signal Check. Check AI search readability on public web pages. Read-only. Zero dependencies. A scan line crosses a page of code." width="820">

<br>

![License: MIT](https://img.shields.io/badge/license-MIT-233D4C?style=flat-square)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-1B303C?style=flat-square)
![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-FD802E?style=flat-square)
![Read-Only](https://img.shields.io/badge/mode-read--only-ACC8A2?style=flat-square&labelColor=1B303C)

**Inspect observable public AI-search technical readability signals from any terminal, MCP client, or allowlisted workflow.**

[Quick Start](#quick-start-python-310-no-external-dependencies) · [Included Ecosystem Shells](#included-ecosystem-shells) · [Security & Network Boundaries](#security--network-boundaries-by-component) · [Privacy & License](#privacy--license)

<br>

<img src="./assets/terminal-demo.gif" alt="Terminal demo showing a real v6 run of python geo_probe.py https://example.com --pretty outputting score 35, 4 gaps, and rule-count scope notice" width="820">

</div>

> **Scope & Compliance Notice:** This tool reports observable public webpage metadata only (`robots.txt` AI crawler rules, `llms.txt`, `sitemap.xml`, meta tags, and JSON-LD structured data). It does **not** guarantee AI search rankings, placement, or citation outcomes. `technical_readiness_score` is a rule count, not a ranking or citation prediction.

## Quick Start (Python 3.10+, No External Dependencies)

```bash
python geo_probe.py https://example.com --pretty
```

Run the included offline unit and SSRF defense tests:

```bash
python -B -m unittest discover -s tests -v
```

## APAC benchmarks and linked badges

[Browse the public leaderboard](benchmarks/latest/README.md) · [Inspect observations](benchmarks/latest/scores.json) · [Suggest a domain](CONTRIBUTING.md)

Open the [offline leaderboard](benchmarks/web/index.html) or [domain lookup](benchmarks/web/lookup.html) straight from disk, with no server or build step. Regenerate both pages from the checked-in snapshot with `python -B benchmark_web.py`; run `python -B benchmark_web.py --check` to check for differences. Lookup stays in your browser and makes no live check.

The table ranks observable technical signals within this sample. A higher score does not imply endorsement, compliance or better placement. Network failures, access controls and incomplete responses can affect the result. Only HTTP 200 HTML homepages with a title receive a badge. Unavailable sites remain visible without a score.

Generate a fresh SVG for a public host or measure the reviewed [APAC domain list](benchmarks/domains.csv). Use a new output folder for each run.

```sh
python -B benchmark.py --badge www.edb.gov.sg > readiness.svg
python -B benchmark.py --out report
```

The first command checks the live host each time and exits nonzero when it cannot issue a badge. Publish only after a successful run. For a static embed use the generated file or a matching SVG from the [snapshot](benchmarks/latest/badges). Keep the surrounding link because image viewers may disable links inside SVG.

```md
[![AI-Search Ready for www.edb.gov.sg](benchmarks/latest/badges/www.edb.gov.sg.svg)](https://topgeoclaim.com/?utm_source=github&utm_medium=readme&utm_campaign=tgc-badge-loop-1218)
```

```html
<a href="https://topgeoclaim.com/?utm_source=github&utm_medium=readme&utm_campaign=tgc-badge-loop-1218"><img src="readiness.svg" alt="AI-Search Ready technical score"></a>
```

**Method.** Start at 100. Subtract 25 each for missing JSON-LD and an explicit root block for a checked AI crawler, 15 each for missing sitemap and missing or invalid llms.txt (HTTP 200, text/plain or text/markdown, at least 20 characters, no HTML document markup at the start), and 10 for a missing description. Floor at zero. This reuses the CLI rules, including their limits. A successful HTTP response may still be a challenge page. Metadata files are checked for availability, not full validity. Region labels describe the sample, not hosting location.

**Network and refresh.** Only anonymous HTTPS GETs of the homepage and three public files, with same-host redirects, per-hop IP validation, 256 KiB per response and an 18-second budget per site. At most three sites run concurrently. After merge, the weekly or manually dispatched default-branch workflow produces a summary and a seven-day artifact. It never pushes to the repository. The checked-in snapshot stays dated until a reviewed refresh. The separate welcome workflow posts fixed guidance for newly opened human issues and pull requests without checking out code.

## Included Ecosystem Shells

| Folder / File | Ecosystem | What It Does |
|---|---|---|
| `geo_probe.py` | CLI / Python | Standalone public-URL inspector with global-unicast pinned-IP SSRF guard, per-hop redirect check, deadline-bounded DNS/connect/fetch budget (default 20s), 256 KiB cap, and query/userinfo stripping across normal & error outputs |
| `pyproject.toml` | Python packaging | Zero-dependency packaging manifest (`geo-probe` and `geo-probe-mcp` entry points) |
| `geo_probe_mcp/mcp_server.py` + `geo_probe_mcp/server.json` | MCP (local stdio) | Read-only stdio MCP server exposing `inspect_geo_signals` (64 KiB max physical line in UTF-8 bytes; oversized lines are drained to newline with a single error; blank lines safely ignored) |
| `n8n/tgc-geo-signal-workflow.json` | n8n Creator Hub | Importable workflow template restricted to **manually allowlisted public `https://` origins only** (`Validate Trusted Origin` pre-flight node -> Homepage & `/llms.txt` -> Merge -> Signal summary) |
| `dify/tgc-geo-signal-workflow.yml` | Dify | Minimal importable DSL workflow restricted to **manually allowlisted public `https://` origins only** (Start node `select` allowlist -> Homepage & `/llms.txt` HTTP status codes) |
| `examples/outbound-signal-adapter.py` | Compatible outbound tools | Neutral signal adapter returning structured JSON gaps for fictional `example.com` testing |
| `tests/test_ssrf_and_probe.py` | Test suite | Offline tests for CGNAT/private/IPv6/redirect SSRF blocking, DNS & preparation-delay deadline enforcement, error-path redaction, and MCP oversized-line/blank-line handling |

## Security & Network Boundaries (By Component)

### 1. Python CLI & Local MCP Server (`geo_probe.py` / `geo_probe_mcp/`)
- **Outbound requests:** Sends read-only HTTP/HTTPS GET requests directly from your machine to the user-specified public target URL (and allowed public redirects). No telemetry or data is sent to TopGEOClaim.
- **Global-unicast-only SSRF guard:** Resolves DNS once per hop and allows only globally routable unicast IPs, explicitly rejecting private, loopback, link-local, multicast, CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`), NAT64, reserved, and IPv4-mapped IPv6 addresses.
- **Pinned-IP + per-hop redirects:** Connects directly to the validated IP (preserving `Host` and TLS SNI/certificate checks) and re-validates every redirect hop (max 5 hops).
- **Total wall-clock time & size budgets:** Per-request timeout (default 8s, max 15s), total wall-clock deadline across DNS resolution, preparation, TCP connect, TLS handshake, redirects, response headers, and chunked body reads (default 20s, max 60s), and 256 KiB response body cap. In Python stdlib, blocking OS `getaddrinfo` runs in a daemon helper thread that is abandoned on deadline expiry so the caller stops waiting and never opens a connection.
- **Query & credential stripping:** Strips URL query strings, fragments, and embedded credentials before requesting and across all normal and error outputs (returning `<invalid-url>` on malformed URLs). Do not pass private or authenticated links.
- **MCP stdio framing:** Reads stdin in UTF-8 bytes up to 64 KiB per physical line; oversized lines are drained through `\n` with one JSON-RPC `-32600` error, and blank lines are skipped cleanly.

### 2. Native Workflow Templates (`n8n/` and `dify/`)
- **Manually allowlisted trusted public origins only:** Both templates restrict outbound requests to explicit manual allowlists (`https://example.com` by default; edit the allowlist node/options manually for your own trusted public sites).
- Native n8n and Dify HTTP Request nodes execute on the host platform and do **not** inherit `geo_probe.py`'s pinned-IP DNS guard or socket-level 256 KiB download cap (n8n disables redirects and slices responses in JS; host platform limits still govern network fetch).
- Never wire arbitrary or untrusted external URLs into these native templates; for untrusted URLs, invoke `geo_probe.py` directly.

## Privacy & License
- The APAC observations cover public sites. The original offline examples use reserved domains (`example.com`, `example.test`).
- Links to [app.topgeoclaim.com](https://app.topgeoclaim.com/?utm_source=github&utm_medium=readme&utm_campaign=tgc-badge-loop-1218) for optional full public checks.
- MIT License. See [LICENSE](LICENSE).

## Install the MCP server

<!-- mcp-name: io.github.topgeoclaim/geo-signal-check -->

After the package is on PyPI:

```json
{"mcpServers": {"geo-signal-check": {"command": "uvx", "args": ["topgeoclaim-geo-probe"]}}}
```

## Use as a GitHub Action

Available after release v0.1.0:

```yaml
- uses: topgeoclaim/geo-signal-check@v0.1.0
  with:
    url: https://example.com
```
