#!/usr/bin/env python3
"""
TopGEOClaim Public GEO Signal Probe (MIT License)

Lightweight, zero-dependency public webpage inspector that checks observable
AI-search technical readability signals on a public HTTP/HTTPS domain:
- robots.txt availability and common AI crawler directives
- llms.txt availability
- sitemap.xml availability
- Homepage title, meta description, canonical tag, and JSON-LD structured data

Strictly read-only, client-side, and public-URL only:
- Resolves DNS once per hop and allows ONLY globally routable unicast IPs
  (explicitly rejecting CGNAT 100.64.0.0/10, private, loopback, link-local,
  multicast, benchmarking, reserved, unspecified, and IPv4-mapped IPv6).
- Connects directly to the validated resolved IP (mitigating DNS rebinding)
  while preserving Host header and TLS SNI + certificate verification.
- Handles HTTP redirects manually, re-validating every hop (max 5 hops).
- Enforces both per-request timeout and a total wall-clock deadline
  (default 20s across DNS lookup, preparation, TCP connect, TLS handshake,
  redirects, headers, and chunked reads), plus a 256 KiB response body cap.
  Note: in Python stdlib, an OS-level getaddrinfo call runs in a daemon helper
  thread that is abandoned on deadline expiry so the caller stops waiting and
  never opens a connection.
- Strips query strings, fragments, and URL credentials across both normal
  and error outputs (returning a fixed safe placeholder on malformed URLs).
- Makes no AI search ranking, placement, or citation guarantees.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any

USER_AGENT = "TopGEOClaim-GEO-Signal-Probe/0.1 (+https://topgeoclaim.com)"
PUBLIC_CHECK_URL = "https://app.topgeoclaim.com"
INVALID_URL_PLACEHOLDER = "<invalid-url>"
SCORE_NOTE = "rule count, not a ranking or citation prediction"
COMPLIANCE_NOTE = (
    "Observable public-page technical readability signals only. "
    "No AI search ranking, placement, or citation outcomes are guaranteed."
)
MAX_REDIRECTS = 5
DEFAULT_TIMEOUT = 8
MAX_TIMEOUT = 15
DEFAULT_TOTAL_TIMEOUT = 20.0
MAX_TOTAL_TIMEOUT = 60.0
DEFAULT_MAX_BYTES = 262144  # 256 KiB
READ_CHUNK_BYTES = 16384

_BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / RFC 6598 shared address space
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("192.0.0.0/24"),   # IETF protocol assignments
)
_BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),   # NAT64
    ipaddress.ip_network("64:ff9b:1::/48"), # Local-use NAT64
    ipaddress.ip_network("100::/64"),       # Discard-only
)

# Functional robots.txt User-Agent tokens checked as audit targets only.
AI_CRAWLER_AGENTS = [
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
]


def sanitize_url(raw_url: str) -> str:
    """
    Strip query string, fragment, and embedded credentials for safe error/output display.
    On any parse failure (e.g., malformed port or invalid syntax), return a fixed safe
    placeholder rather than echoing raw input.
    """
    cleaned = str(raw_url).strip().split("#", 1)[0].split("?", 1)[0]
    if not cleaned:
        return ""
    has_scheme = "://" in cleaned
    try:
        parsed = urllib.parse.urlparse(cleaned if has_scheme else "https://" + cleaned)
        host = parsed.hostname
        port = parsed.port  # Validates integer port range; raises ValueError on bad port
        if not host:
            return INVALID_URL_PLACEHOLDER
        if ":" in host and not host.startswith("["):
            host_display = f"[{host}]"
        else:
            host_display = host
        netloc = f"{host_display}:{port}" if port is not None else host_display
        path = parsed.path or ""
        if has_scheme:
            if not parsed.scheme:
                return INVALID_URL_PLACEHOLDER
            return f"{parsed.scheme}://{netloc}{path}"
        return f"{netloc}{path}"
    except Exception:
        return INVALID_URL_PLACEHOLDER


def _sanitize_error_message(err: BaseException) -> str:
    """Remove any accidental userinfo, query strings, or fragments from exception text."""
    msg = str(err)
    msg = re.sub(r"(https?://)([^/\s'\"<>@]+)@", r"\1", msg, flags=re.IGNORECASE)
    msg = re.sub(r"[^\s'\"<>/@]+:[^\s'\"<>/@]+@", "<redacted>@", msg)
    msg = re.sub(r"\?[^\s'\"<>]+", "", msg)
    msg = re.sub(r"#[^\s'\"<>]+", "", msg)
    return msg


def _is_non_public_ip(ip_str: str) -> bool:
    """Return True unless ip_str is a globally routable public unicast IP."""
    ip_obj = ipaddress.ip_address(ip_str)

    # Check embedded IPv4 addresses on IPv6 (mapped, 6to4, Teredo)
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_non_public_ip(str(ip_obj.ipv4_mapped)):
            return True
        if ip_obj.sixtofour is not None and _is_non_public_ip(str(ip_obj.sixtofour)):
            return True
        if ip_obj.teredo is not None:
            for teredo_ip in ip_obj.teredo:
                if _is_non_public_ip(str(teredo_ip)):
                    return True
        for net in _BLOCKED_V6_NETWORKS:
            if ip_obj in net:
                return True
    else:
        for net in _BLOCKED_V4_NETWORKS:
            if ip_obj in net:
                return True

    if not ip_obj.is_global:
        return True
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    return False


def _resolve_host_with_deadline(
    host: str,
    port: int,
    deadline: float | None = None,
) -> list[Any]:
    """Resolve hostname via socket.getaddrinfo while respecting an optional monotonic deadline."""
    if deadline is None:
        return socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Total time budget exceeded.")

    box: dict[str, Any] = {}

    def _worker() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except BaseException as exc:  # pragma: no cover - re-raised on caller thread
            box["error"] = exc

    worker = threading.Thread(target=_worker, daemon=True)
    worker.start()
    worker.join(timeout=remaining)

    if worker.is_alive():
        raise TimeoutError("Total time budget exceeded.")
    if (deadline - time.monotonic()) <= 0:
        raise TimeoutError("Total time budget exceeded.")
    if "error" in box:
        raise box["error"]
    return box.get("infos", [])


def resolve_and_validate_url(
    raw_url: str,
    strip_query: bool = True,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Validate URL scheme/host, strip query/fragment by default, and resolve DNS once."""
    if deadline is not None and (deadline - time.monotonic()) <= 0:
        raise TimeoutError("Total time budget exceeded.")

    url = raw_url.strip()
    if not url:
        raise ValueError("URL must not be empty.")
    if "://" not in url:
        url = "https://" + url
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        raise ValueError("Invalid URL syntax.") from None
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a valid hostname.")
    low_host = host.lower().rstrip(".")
    if low_host in ("localhost", "localhost.localdomain") or low_host.endswith(".local"):
        raise ValueError("Localhost and local network hosts are not allowed.")

    try:
        explicit_port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL port.") from None
    port = explicit_port or (443 if parsed.scheme == "https" else 80)

    # Check if host is a literal IP first
    pinned_ip: str | None = None
    try:
        if _is_non_public_ip(host):
            raise ValueError("Non-global, private, CGNAT, or reserved IP addresses are not allowed.")
        pinned_ip = host
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
        # Host is a domain name; resolve once within deadline and verify EVERY returned IP
        try:
            infos = _resolve_host_with_deadline(host, port, deadline=deadline)
        except socket.gaierror as dns_err:
            raise ValueError(f"Could not resolve hostname '{host}': {dns_err}") from dns_err
        if not infos:
            raise ValueError(f"Hostname '{host}' resolved to no addresses.")
        for info in infos:
            candidate_ip = info[4][0]
            if _is_non_public_ip(candidate_ip):
                raise ValueError(f"Hostname '{host}' resolves to a non-public IP address.")
            if pinned_ip is None:
                pinned_ip = candidate_ip

    if deadline is not None and (deadline - time.monotonic()) <= 0:
        raise TimeoutError("Total time budget exceeded.")

    assert pinned_ip is not None
    path = parsed.path if parsed.path else "/"
    if not strip_query and parsed.query:
        path = f"{path}?{parsed.query}"
    host_display = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    netloc = f"{host_display}:{explicit_port}" if explicit_port is not None else host_display
    normalized_url = f"{parsed.scheme}://{netloc}{path}"

    return {
        "scheme": parsed.scheme,
        "host": host,
        "netloc": netloc,
        "port": port,
        "pinned_ip": pinned_ip,
        "path": path,
        "url": normalized_url,
    }


def validate_public_url(raw_url: str, deadline: float | None = None) -> str:
    return resolve_and_validate_url(raw_url, strip_query=True, deadline=deadline)["url"]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP address within a deadline."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        timeout: float,
        deadline: float | None = None,
    ) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip
        self._deadline = deadline

    def connect(self) -> None:
        effective_timeout = self.timeout
        if self._deadline is not None:
            rem = self._deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Total time budget exceeded.")
            effective_timeout = min(float(self.timeout), rem)

        sock = socket.create_connection((self._pinned_ip, self.port), effective_timeout)
        if self._deadline is not None:
            rem = self._deadline - time.monotonic()
            if rem <= 0:
                try:
                    sock.close()
                except Exception:
                    pass
                raise TimeoutError("Total time budget exceeded.")
            sock.settimeout(min(float(self.timeout), rem))
        self.sock = sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated IP while verifying TLS within a deadline."""

    def __init__(
        self,
        pinned_ip: str,
        original_host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
        deadline: float | None = None,
    ) -> None:
        super().__init__(original_host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._original_host = original_host
        self._deadline = deadline

    def connect(self) -> None:
        effective_timeout = self.timeout
        if self._deadline is not None:
            rem = self._deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Total time budget exceeded.")
            effective_timeout = min(float(self.timeout), rem)

        raw_sock = socket.create_connection((self._pinned_ip, self.port), effective_timeout)
        if self._deadline is not None:
            rem = self._deadline - time.monotonic()
            if rem <= 0:
                try:
                    raw_sock.close()
                except Exception:
                    pass
                raise TimeoutError("Total time budget exceeded.")
            raw_sock.settimeout(min(float(self.timeout), rem))

        tls_sock = self._context.wrap_socket(raw_sock, server_hostname=self._original_host)
        if self._deadline is not None:
            rem = self._deadline - time.monotonic()
            if rem <= 0:
                try:
                    tls_sock.close()
                except Exception:
                    pass
                raise TimeoutError("Total time budget exceeded.")
            tls_sock.settimeout(min(float(self.timeout), rem))
        self.sock = tls_sock


def _timeout_result(raw_url: str) -> dict[str, Any]:
    return {
        "ok": False,
        "status": 0,
        "final_url": sanitize_url(raw_url),
        "content_type": "",
        "body": "",
        "error": "Total time budget exceeded.",
    }


def fetch_url(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = MAX_REDIRECTS,
    raise_on_ssrf: bool = False,
    deadline: float | None = None,
    same_origin: bool = False,
) -> dict[str, Any]:
    """Fetch a public URL with pinned-IP connection, per-hop SSRF validation, and total deadline."""
    current_url = url
    ssl_ctx = None
    effective_deadline = deadline if deadline is not None else (time.monotonic() + DEFAULT_TOTAL_TIMEOUT)

    for hop in range(max_redirects + 1):
        remaining = effective_deadline - time.monotonic()
        if remaining <= 0:
            return _timeout_result(current_url)

        try:
            target = resolve_and_validate_url(
                current_url, strip_query=True, deadline=effective_deadline
            )
        except TimeoutError:
            return _timeout_result(current_url)
        except ValueError as ssrf_err:
            if raise_on_ssrf:
                raise
            return {
                "ok": False,
                "status": 0,
                "final_url": sanitize_url(current_url),
                "content_type": "",
                "body": "",
                "error": _sanitize_error_message(ssrf_err),
            }

        # Re-check remaining budget AFTER DNS resolution and BEFORE creating connection
        remaining = effective_deadline - time.monotonic()
        if remaining <= 0:
            return _timeout_result(target["url"])

        hop_timeout = min(float(timeout), remaining)
        conn: http.client.HTTPConnection | None = None
        try:
            if target["scheme"] == "https":
                if ssl_ctx is None:
                    ssl_ctx = ssl.create_default_context()
                conn = _PinnedHTTPSConnection(
                    pinned_ip=target["pinned_ip"],
                    original_host=target["host"],
                    port=target["port"],
                    timeout=hop_timeout,
                    context=ssl_ctx,
                    deadline=effective_deadline,
                )
            else:
                conn = _PinnedHTTPConnection(
                    pinned_ip=target["pinned_ip"],
                    port=target["port"],
                    timeout=hop_timeout,
                    deadline=effective_deadline,
                )

            headers = {
                "Host": target["netloc"],
                "User-Agent": USER_AGENT,
                "Accept-Encoding": "identity",
                "Connection": "close",
            }
            # Final deadline check right before initiating request/connect
            rem = effective_deadline - time.monotonic()
            if rem <= 0:
                return _timeout_result(target["url"])
            conn.timeout = min(float(timeout), rem)

            conn.request("GET", target["path"], headers=headers)

            rem = effective_deadline - time.monotonic()
            if rem <= 0:
                return _timeout_result(target["url"])
            if getattr(conn, "sock", None) is not None:
                try:
                    conn.sock.settimeout(min(float(timeout), rem))
                except Exception:
                    pass

            resp = conn.getresponse()
            status = resp.status
            location = resp.getheader("Location")

            if status in (301, 302, 303, 307, 308) and location:
                rem = effective_deadline - time.monotonic()
                if rem <= 0:
                    return _timeout_result(target["url"])
                if getattr(conn, "sock", None) is not None:
                    try:
                        conn.sock.settimeout(min(float(timeout), rem))
                    except Exception:
                        pass
                resp.read(1024)
                if hop >= max_redirects:
                    return {
                        "ok": False,
                        "status": status,
                        "final_url": target["url"],
                        "content_type": "",
                        "body": "",
                        "error": f"Exceeded maximum redirects ({max_redirects}).",
                    }
                current_url = urllib.parse.urljoin(target["url"], location.strip())
                if same_origin:
                    dest = urllib.parse.urlsplit(current_url)
                    if dest.scheme != "https" or dest.netloc.lower() != urllib.parse.urlsplit(url).netloc.lower():
                        return {"ok": False, "status": status, "final_url": target["url"],
                                "content_type": "", "body": "", "error": "Off-origin redirect"}
                continue

            chunks: list[bytes] = []
            total_read = 0
            limit_plus_one = max_bytes + 1
            while total_read < limit_plus_one:
                rem = effective_deadline - time.monotonic()
                if rem <= 0:
                    return _timeout_result(target["url"])
                if getattr(conn, "sock", None) is not None:
                    try:
                        conn.sock.settimeout(min(float(timeout), rem))
                    except Exception:
                        pass
                to_read = min(READ_CHUNK_BYTES, limit_plus_one - total_read)
                chunk = resp.read(to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total_read += len(chunk)

            raw = b"".join(chunks)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            text = raw.decode("utf-8", errors="replace")
            ok = 200 <= status < 300
            result: dict[str, Any] = {
                "ok": ok,
                "status": status,
                "final_url": target["url"],
                "content_type": resp.getheader("Content-Type", "") or "",
                "body": text if ok else "",
                "truncated": truncated,
            }
            if not ok:
                result["error"] = f"HTTP {status}"
            return result
        except TimeoutError:
            return _timeout_result(target["url"])
        except Exception as err:
            return {
                "ok": False,
                "status": 0,
                "final_url": target["url"],
                "content_type": "",
                "body": "",
                "error": _sanitize_error_message(err),
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    return {
        "ok": False,
        "status": 0,
        "final_url": sanitize_url(current_url),
        "content_type": "",
        "body": "",
        "error": "Redirect loop terminated.",
    }


def parse_robots_blocks(robots_text: str) -> list[str]:
    """Return AI crawlers that robots.txt disallows at root '/' (grouping as in RFC 9309)."""
    groups: list[tuple[set[str], set[tuple[str, str]]]] = []
    in_agent_run = False
    for raw_line in robots_text.lstrip("\ufeff").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key = key.lower()
        if key == "user-agent":
            if not in_agent_run:
                groups.append((set(), set()))
                in_agent_run = True
            groups[-1][0].add(val.lower())
        elif key in ("allow", "disallow") and groups:
            in_agent_run = False
            groups[-1][1].add((key, val))

    blocked: list[str] = []
    for agent in AI_CRAWLER_AGENTS:
        # A crawler follows the groups that name it; '*' applies only when none does.
        matching = [rules for names, rules in groups if agent.lower() in names]
        if not matching:
            matching = [rules for names, rules in groups if "*" in names]
        merged = set().union(*matching)
        if ("disallow", "/") in merged and ("allow", "/") not in merged:
            blocked.append(agent)
    return blocked


def extract_html_signals(html: str) -> dict[str, Any]:
    title_match = re.search(r"<title[^>]*>(.*?)</title>", html, flags=re.IGNORECASE | re.DOTALL)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""

    meta_desc = ""
    for m in re.finditer(r"<meta\s+[^>]*>", html, flags=re.IGNORECASE):
        tag = m.group(0)
        if re.search(r'name\s*=\s*["\']description["\']', tag, flags=re.IGNORECASE):
            cm = re.search(r'content\s*=\s*["\']([^"\']*)["\']', tag, flags=re.IGNORECASE)
            if cm:
                meta_desc = cm.group(1).strip()
                break

    has_canonical = bool(
        re.search(r'<link\s+[^>]*rel\s*=\s*["\']canonical["\']', html, flags=re.IGNORECASE)
    )

    ld_blocks = re.findall(
        r'<script[^>]*type\s*=\s*["\']application/ld\+json["\'][^>]*>(.*?)</script>',
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    schema_types: list[str] = []
    for block in ld_blocks:
        try:
            data = json.loads(block.strip())
            items = data if isinstance(data, list) else [data]
            for item in items:
                if isinstance(item, dict):
                    if "@graph" in item and isinstance(item["@graph"], list):
                        for node in item["@graph"]:
                            if isinstance(node, dict) and "@type" in node:
                                t = node["@type"]
                                schema_types.extend(t if isinstance(t, list) else [str(t)])
                    elif "@type" in item:
                        t = item["@type"]
                        schema_types.extend(t if isinstance(t, list) else [str(t)])
        except json.JSONDecodeError:
            continue

    return {
        "title_present": bool(title),
        "title_length": len(title),
        "meta_description_present": bool(meta_desc),
        "canonical_present": has_canonical,
        "jsonld_block_count": len(ld_blocks),
        "schema_types": sorted(set(schema_types)),
    }


def has_llms_text(result):
    media = result.get("content_type", "").partition(";")[0].strip().lower()
    body = result["body"].strip().lstrip("\ufeff").strip()
    return (result["ok"] and result.get("status") == 200
            and media in ("text/plain", "text/markdown")
            and len(body) >= 20
            and not re.search(r"<(?:!doctype\s+html|html|head|body)\b", body[:1024], re.I))


def inspect_site(
    raw_url: str,
    timeout: float = DEFAULT_TIMEOUT,
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT,
    deadline: float | None = None,
    same_origin: bool = False,
) -> dict[str, Any]:
    policy = {"same_origin": True} if same_origin else {}
    clamped_timeout = max(0.05, min(float(timeout), float(MAX_TIMEOUT)))
    clamped_total = max(0.05, min(float(total_timeout), float(MAX_TOTAL_TIMEOUT)))
    local_deadline = time.monotonic() + clamped_total
    effective_deadline = min(local_deadline, deadline) if deadline is not None else local_deadline

    try:
        target_url = validate_public_url(raw_url, deadline=effective_deadline)
    except TimeoutError:
        safe_url = sanitize_url(raw_url)
        page = _timeout_result(safe_url)
        robots = _timeout_result(safe_url)
        llms = _timeout_result(safe_url)
        sitemap = _timeout_result(safe_url)
        target_url = safe_url
    else:
        parsed = urllib.parse.urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        page = fetch_url(
            target_url, timeout=clamped_timeout, raise_on_ssrf=True, deadline=effective_deadline, **policy
        )
        robots = fetch_url(f"{origin}/robots.txt", timeout=clamped_timeout, deadline=effective_deadline, **policy)
        llms = fetch_url(f"{origin}/llms.txt", timeout=clamped_timeout, deadline=effective_deadline, **policy)
        sitemap = fetch_url(f"{origin}/sitemap.xml", timeout=clamped_timeout, deadline=effective_deadline, **policy)

    html_sig = extract_html_signals(page["body"]) if page["ok"] else {
        "title_present": False,
        "title_length": 0,
        "meta_description_present": False,
        "canonical_present": False,
        "jsonld_block_count": 0,
        "schema_types": [],
    }
    blocked_ai = parse_robots_blocks(robots["body"]) if robots["ok"] else []

    gaps: list[dict[str, str]] = []
    if not page["ok"]:
        gaps.append({
            "code": "HOMEPAGE_UNREACHABLE",
            "severity": "high",
            "detail": f"Target URL returned {page.get('error', 'an error')}.",
        })
    llms_present = has_llms_text(llms)
    if not llms_present:
        gaps.append({
            "code": "MISSING_LLMS_TXT",
            "severity": "medium",
            "detail": "No eligible plain text or Markdown /llms.txt file was observed at the site root.",
        })
    if not sitemap["ok"]:
        gaps.append({
            "code": "MISSING_SITEMAP_XML",
            "severity": "medium",
            "detail": "No public /sitemap.xml file was observed at the site root.",
        })
    if html_sig["jsonld_block_count"] == 0:
        gaps.append({
            "code": "MISSING_JSONLD_SCHEMA",
            "severity": "high",
            "detail": "No application/ld+json structured data blocks were observed on the target page.",
        })
    if not html_sig["meta_description_present"]:
        gaps.append({
            "code": "MISSING_META_DESCRIPTION",
            "severity": "low",
            "detail": "No meta description tag was observed on the target page.",
        })
    if blocked_ai:
        gaps.append({
            "code": "AI_CRAWLERS_DISALLOWED",
            "severity": "high",
            "detail": f"robots.txt disallows root access for: {', '.join(blocked_ai)}.",
        })

    # Transparent rule-based gap count (0-100), not a ranking or citation prediction
    score = 100
    penalties = {"high": 25, "medium": 15, "low": 10}
    for g in gaps:
        score -= penalties.get(g["severity"], 10)
    score = max(0, score)

    return {
        "checked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_url": target_url,
        "http_status": page["status"],
        **({"homepage_html": page.get("content_type", "").split(";")[0].strip().lower()
            in ("text/html", "application/xhtml+xml")} if same_origin else {}),
        "technical_readiness_score": score,
        "score_note": SCORE_NOTE,
        "signals": {
            "robots_txt_present": robots["ok"],
            "robots_ai_crawlers_blocked": blocked_ai,
            "llms_txt_present": llms_present,
            "sitemap_xml_present": sitemap["ok"],
            **html_sig,
        },
        "gaps": gaps,
        "signal_triggered": len(gaps) > 0,
        "public_check_url": PUBLIC_CHECK_URL,
        "compliance_note": COMPLIANCE_NOTE,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect observable public AI-search technical readability signals for a URL."
    )
    parser.add_argument("url", help="Public website URL (e.g., https://example.com; query strings are stripped)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT}, max: {MAX_TIMEOUT})",
    )
    parser.add_argument(
        "--total-timeout",
        type=float,
        default=DEFAULT_TOTAL_TIMEOUT,
        help=f"Total wall-clock budget in seconds (default: {int(DEFAULT_TOTAL_TIMEOUT)}, max: {int(MAX_TOTAL_TIMEOUT)})",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    args = parser.parse_args()

    try:
        result = inspect_site(args.url, timeout=args.timeout, total_timeout=args.total_timeout)
    except ValueError as err:
        print(json.dumps({"error": _sanitize_error_message(err)}, ensure_ascii=False), file=sys.stderr)
        return 2

    if args.pretty:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
