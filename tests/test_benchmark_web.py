"""Offline checks for the checked-in APAC pages and their generator."""

import contextlib
import copy
from html.parser import HTMLParser
import io
import json
from pathlib import Path
import re
import socket
import tempfile
import unittest
from unittest.mock import patch

import benchmark
import benchmark_web as web


class Node:
    def __init__(self, tag="", attrs=()):
        self.tag = tag
        self.attrs = dict(attrs)
        self.children = []

    def find(self, tag=None, **attrs):
        found = []
        if (tag is None or self.tag == tag) and all(self.attrs.get(k) == v for k, v in attrs.items()):
            found.append(self)
        for child in self.children:
            if isinstance(child, Node):
                found.extend(child.find(tag, **attrs))
        return found

    def text(self):
        return "".join(child.text() if isinstance(child, Node) else child for child in self.children)


class Document(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=True)
        self.root = Node()
        self.stack = [self.root]
        self.feed(text)
        self.close()

    def handle_starttag(self, tag, attrs):
        node = Node(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in {"meta", "input", "br", "hr", "img", "link", "source", "wbr"}:
            self.stack.append(node)

    def handle_endtag(self, tag):
        if self.stack[-1].tag != tag:
            raise AssertionError(f"Unbalanced HTML at {tag}")
        self.stack.pop()

    def handle_data(self, data):
        self.stack[-1].children.append(data)


def visible_text(node):
    """Ignore the duplicated narrow-screen labels when comparing table values."""
    if isinstance(node, str):
        return node
    if node.attrs.get("aria-hidden") == "true":
        return ""
    return "".join(visible_text(child) for child in node.children)


class BenchmarkWebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads(web.SOURCE.read_text(encoding="utf-8"))
        cls.pages = web.render(cls.rows)
        cls.docs = {name: Document(text).root for name, text in cls.pages.items()}

    def test_checked_in_pages_are_deterministic_utf8_lf(self):
        for name, text in self.pages.items():
            with self.subTest(page=name):
                data = (web.OUTPUT / name).read_bytes()
                self.assertEqual(data, text.encode("utf-8"))
                self.assertNotIn(b"\r", data)
                self.assertFalse(data.startswith(b"\xef\xbb\xbf"))
                self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(web.render(list(reversed(self.rows))), self.pages)

    def test_cli_write_check_drift_missing_and_no_network(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(web, "OUTPUT", Path(folder)), \
                patch.object(socket, "socket", side_effect=AssertionError("No network")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(web.main([]), 0)
            self.assertEqual(web.main(["--check"]), 0)
            page = Path(folder) / "lookup.html"
            page.write_bytes(page.read_bytes().replace(b"Look up a domain", b"Changed", 1))
            changed = page.read_bytes()
            self.assertEqual(web.main(["--check"]), 1)
            self.assertEqual(page.read_bytes(), changed, "--check must not repair files")
            self.assertEqual(web.main([]), 0)
            page.unlink()
            self.assertEqual(web.main(["--check"]), 1)
            self.assertFalse(page.exists())

    def test_all_50_ranks_scores_and_regions_match_snapshot_readme(self):
        readme = (web.SOURCE.parent / "README.md").read_text(encoding="utf-8")
        expected = {}
        for line in readme.splitlines():
            if re.match(r"\| (?:\d+|—) \| www\.", line):
                rank, domain, region, score = [cell.strip() for cell in line.split("|")[1:5]]
                expected[domain] = (rank, region, score)
        self.assertEqual(len(expected), 50)
        table_rows = self.docs["index.html"].find("tr")
        actual = {}
        unscored_seen = False
        for row in table_rows:
            if "data-region" not in row.attrs:
                continue
            cells = [c for c in row.children if isinstance(c, Node)]
            rank, name, region, score, missing = [visible_text(c).strip() for c in cells]
            unscored = row.attrs["data-scored"] == "no"
            if unscored:
                unscored_seen = True
                self.assertEqual(rank, "Unranked")
                self.assertEqual(score, "Not scored")
                self.assertIn("could not be scored", missing)
            else:
                self.assertFalse(unscored_seen)
            actual[name] = ("—" if unscored else rank, region, "—" if unscored else score.split()[0])
            self.assertEqual(cells[1].find("a")[0].attrs["href"], "lookup.html#" + name)
        self.assertEqual(actual, expected)
        embedded = self.embedded()
        for row in embedded["rows"]:
            rank, region, score = expected[row["domain"]]
            self.assertEqual(row["rank"], None if rank == "—" else int(rank))
            self.assertEqual(row["score"], None if score == "—" else int(score))
            self.assertEqual(row["region"], region)

    def embedded(self, document=None):
        document = document or self.docs["lookup.html"]
        return json.loads(document.find("script", id="snapshot-data")[0].text())

    def test_ties_share_competition_rank(self):
        rows = [dict(domain=name + ".test", region="SG", status=status, score=score,
                     gaps=gaps, checked="2026-12-17T00:00:00Z")
                for name, score, status, gaps in [
                    ("d", None, 0, []), ("c", 75, 200, ["MISSING_JSONLD_SCHEMA"]),
                    ("b", 100, 200, []), ("a", 100, 200, [])]]
        prepared, _ = web.prepare(rows)
        self.assertEqual([(r["domain"], r["rank"]) for r in prepared],
                         [("a.test", 1), ("b.test", 1), ("c.test", 3), ("d.test", None)])

    def test_gap_explanations_and_points_for_every_scored_row(self):
        points = {"AI_CRAWLERS_DISALLOWED": 25, "MISSING_JSONLD_SCHEMA": 25,
                  "MISSING_LLMS_TXT": 15, "MISSING_SITEMAP_XML": 15, "MISSING_META_DESCRIPTION": 10}
        checks = self.embedded()["checks"]
        self.assertEqual(set(checks), set(points))
        for code, deduction in points.items():
            self.assertEqual(checks[code]["points"], deduction)
            self.assertGreater(len(checks[code]["meaning"].split()), 8)
            self.assertNotIn(code, checks[code]["meaning"])
            for doc in self.docs.values():
                method = doc.find("section", **{"class": "method"})[0].text()
                self.assertIn(checks[code]["meaning"], method)
                self.assertIn(f'{checks[code]["label"]}: {deduction} points.', method)
        for row in self.rows:
            if row["score"] is not None:
                self.assertEqual(max(0, 100 - sum(points[g] for g in row["gaps"])), row["score"])
        self.assertIn("labelled information", checks["MISSING_JSONLD_SCHEMA"]["meaning"])
        self.assertIn("lists pages", checks["MISSING_SITEMAP_XML"]["meaning"])
        self.assertIn("text file", checks["MISSING_LLMS_TXT"]["meaning"])

    def test_unknown_gaps_and_inconsistent_scores_fail(self):
        for score in [100, None]:
            row = dict(self.rows[0], score=score, gaps=["FUTURE_UNKNOWN_CODE"])
            with self.subTest(score=score), self.assertRaisesRegex(ValueError, "Unknown gap code"):
                web.render([row])
        for changes in [dict(score=0), dict(score=True), dict(score=101), dict(status=0),
                        dict(gaps=["MISSING_LLMS_TXT", "MISSING_LLMS_TXT"])]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                web.render([dict(self.rows[0], **changes)])

    def test_hostile_values_are_escaped_in_text_attributes_and_script_json(self):
        hostile = '\"></option></select><script>alert("x")</script><img src="https://evil.test">&\u2028\u2029'
        rows = copy.deepcopy(self.rows)
        rows[0]["region"] = hostile
        checks = copy.deepcopy(web.CHECKS)
        checks["MISSING_LLMS_TXT"].update(label=hostile, meaning=hostile)
        with patch.object(web, "CHECKS", checks):
            pages = web.render(rows)
        for name, text in pages.items():
            doc = Document(text).root
            self.assertFalse(doc.find("img"))
            self.assertEqual(len(doc.find("script")), 2 if name == "lookup.html" else 1)
            self.assertIn("&lt;script&gt;", text)
            self.assertNotIn(hostile, text)
        doc = Document(pages["lookup.html"]).root
        payload = doc.find("script", id="snapshot-data")[0].text()
        self.assertNotIn("<", payload)
        self.assertNotIn("&", payload)
        self.assertIn("\\u003c/script\\u003e", payload)
        embedded = self.embedded(doc)
        self.assertEqual(embedded["rows"][0]["region"], hostile)
        self.assertEqual(embedded["checks"]["MISSING_LLMS_TXT"]["meaning"], hostile)
        index = Document(pages["index.html"]).root
        self.assertEqual(index.find("tr", **{"data-region": hostile})[0].attrs["data-region"], hostile)
        for domain in ['x.test\"><script>alert(1)</script>', "https://x.test", "x.test\n"]:
            with self.subTest(domain=domain), self.assertRaises(ValueError):
                web.render([dict(self.rows[0], domain=domain)])
        for key, value in [("checked", hostile), ("status", hostile), ("score", hostile)]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                web.render([dict(self.rows[0], **{key: value})])

    def test_exactly_one_external_link_in_each_footer_and_no_resources(self):
        for name, doc in self.docs.items():
            with self.subTest(page=name):
                links = doc.find("a")
                external = [a for a in links if re.match(r"https?://", a.attrs.get("href", ""))]
                self.assertEqual(len(external), 1)
                self.assertEqual(external[0].attrs["href"], benchmark.HOME)
                self.assertEqual(external[0].text(), "TopGEOClaim")
                self.assertEqual(doc.find("footer")[0].find("a"), external)
                for a in links:
                    self.assertNotIn("ping", a.attrs)
                    self.assertTrue(a in external or a.attrs["href"].startswith(("#", "index.html", "lookup.html")))
                for tag in ["img", "link", "iframe", "object", "embed", "audio", "video", "source", "base"]:
                    self.assertFalse(doc.find(tag))
                for node in doc.find():
                    self.assertFalse(set(node.attrs) & {"src", "srcset", "background", "action", "formaction"})
                style = doc.find("style")[0].text()
                self.assertNotRegex(style, r"(?i)url\s*\(|@import|@font-face")
                for script in doc.find("script"):
                    if script.attrs.get("type") == "application/json":
                        continue
                    self.assertNotRegex(script.text(), r"\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|innerHTML|outerHTML|localStorage|sessionStorage|indexedDB|document\.cookie")
                csp = doc.find("meta", **{"http-equiv": "Content-Security-Policy"})[0].attrs["content"]
                self.assertIn("connect-src 'none'", csp)
                self.assertIn("form-action 'none'", csp)
                self.assertEqual([n.tag for n in doc.find("main")[0].children if isinstance(n, Node)][0], "header")
                body = doc.find("div", **{"class": "wrap"})[0]
                self.assertEqual([n.tag for n in body.children if isinstance(n, Node)][-1], "footer")

    def test_scope_dates_counts_and_unscored_language(self):
        for name, doc in self.docs.items():
            header = doc.find("header")[0]
            self.assertIn(web.SCOPE, header.text())
            self.assertIn("40 of 50 homepages scored", header.text())
            dates = {r["checked"][:10] for r in self.rows}
            self.assertEqual({t.attrs["datetime"] for t in header.find("time")}, dates)
            self.assertNotIn("\u2014", doc.text())
        status0 = next(r for r in self.docs["index.html"].find("tr") if "Unavailable (status 0)" in r.text())
        self.assertIn("Not scored", status0.text())
        self.assertNotIn("0 / 100", status0.text())
        self.assertIn("not a finding of fault", self.docs["index.html"].text())

    def test_accessible_offline_structure_and_shared_style(self):
        styles = []
        for doc in self.docs.values():
            self.assertEqual(doc.find("html")[0].attrs["lang"], "en")
            self.assertEqual(len(doc.find("h1")), 1)
            self.assertEqual(doc.find("a")[0].attrs["href"], "#main")
            self.assertEqual(doc.find("main")[0].attrs["id"], "main")
            styles.append(doc.find("style")[0].text())
        self.assertEqual(styles[0], styles[1])
        for rule in ["prefers-reduced-motion", "color-scheme: light", ":focus-visible", "min-height: 44px", "font-size: 16px"]:
            self.assertIn(rule, styles[0])
        table = self.docs["index.html"].find("table")
        self.assertEqual(len(table), 1)
        self.assertTrue(table[0].find("caption"))
        for row in table[0].find("tr"):
            self.assertEqual(row.attrs["role"], "row")
        for cell in table[0].find("th"):
            self.assertIn(cell.attrs["scope"], {"row", "rowgroup", "col"})
        self.assertIn("hidden", self.docs["index.html"].find(id="region-controls")[0].attrs)
        self.assertEqual(self.docs["index.html"].find(id="filter-count")[0].attrs["aria-live"], "polite")
        lookup = self.docs["lookup.html"]
        self.assertEqual(len(lookup.find("input")), 1)
        self.assertEqual(len(lookup.find("button")), 1)
        self.assertEqual(lookup.find("label")[0].attrs["for"], lookup.find("input")[0].attrs["id"])
        self.assertEqual(len(lookup.find("datalist")[0].find("option")), 50)
        self.assertEqual(lookup.find("noscript")[0].find("a")[0].attrs["href"], "index.html")
        self.assertEqual(lookup.find(id="result")[0].attrs["aria-live"], "polite")
        for part in ("lookup-form", "result"):
            self.assertIn("hidden", lookup.find(id=part)[0].attrs, "without a script only the link to the leaderboard shows")

    def test_text_palette_meets_minimum_contrast(self):
        def luminance(color):
            channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            linear = [c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4 for c in channels]
            return sum(c * weight for c, weight in zip(linear, (.2126, .7152, .0722)))

        # Body, links, table header/command, button and button hover.
        for foreground, background in [("#233D4C", "#F7EEE3"), ("#1B303C", "#F7EEE3"),
                                       ("#233D4C", "#CBDDE9"), ("#F7EEE3", "#233D4C"),
                                       ("#F7EEE3", "#1B303C")]:
            with self.subTest(foreground=foreground, background=background):
                values = sorted([luminance(foreground), luminance(background)])
                self.assertGreaterEqual((values[1] + .05) / (values[0] + .05), 4.5)
        self.assertNotRegex(web.STYLE, r"(?:^|[;{])\s*color:\s*#FD802E")


if __name__ == "__main__":
    unittest.main()
