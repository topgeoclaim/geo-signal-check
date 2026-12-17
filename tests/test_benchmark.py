import contextlib
import io
import json
import socket
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import benchmark as b
import geo_probe


class BenchmarkTests(unittest.TestCase):
    def test_llms_content(self):
        doc = "# About the organisation\nLinks and guidance"
        for media, body, valid in [
                ("text/plain; charset=UTF-8", doc, True),
                ("Text/Markdown", doc, True),
                ("text/html", doc, False),
                ("text/plain", " \ufeff <!DoCtYpE HTML><title>Missing</title>", False),
                ("text/plain", "<html><body>404</body></html>", False),
                ("text/markdown", "too short", False),
                ("", doc, False)]:
            with self.subTest(media=media, body=body):
                result = dict(status=200, ok=True, content_type=media, body=body)
                self.assertEqual(geo_probe.has_llms_text(result), valid)
                result.update(status=404, ok=False)
                self.assertFalse(geo_probe.has_llms_text(result))

    def test_input_boundaries(self):
        for value in ["127.0.0.1", "localhost", "oops/../x.com", "x.com:443",
                      "x.com?y", "a<svg>.test", "foo..com", "x@y.com", "x.com\n"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                b.measure(value)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "domains.csv"
            for text in ["a.test,SG\na.test,MY", "a.test,<b>", "bad", ""]:
                path.write_text("domain,region\n" + text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    b.read_sites(path)

    def test_dynamic_badge(self):
        for score in [-1,101,None,True,1.1,"100"]:
            with self.assertRaises(ValueError):
                b.svg("a.test",score)
        with patch.object(b, "measure", return_value={"score": 75}), \
             patch("sys.argv", ["benchmark.py", "--badge", "a.test"]), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            b.main()
        self.assertEqual(output.getvalue(), b.svg("a.test",75))
        self.assertIn("75/100", output.getvalue())

    def test_reject_non_html_and_errors(self):
        for status, html, title in [(403,True,True),(200,False,True),(200,True,False)]:
            result = dict(http_status=status, homepage_html=html, signals={"title_present":title},
                          checked_at_utc="now", technical_readiness_score=85)
            with patch.object(b,"inspect_site",return_value=result) as probe:
                self.assertIsNone(b.measure("a.test")["score"])
                self.assertTrue(probe.call_args.kwargs["same_origin"])
        with patch.object(b, "inspect_site", side_effect=ValueError("redacted")):
            self.assertIsNone(b.measure("a.test")["score"])

    def test_off_origin_is_never_followed(self):
        for dest in ["http://a.test/", "https://b.test/", "//a.test:8443/"]:
            with patch("geo_probe.ssl.create_default_context"), \
                 patch("socket.getaddrinfo", return_value=[
                     (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34",443))
                 ]) as dns, patch("geo_probe._PinnedHTTPSConnection") as conn:
                response = conn.return_value.getresponse.return_value
                response.status = 302
                response.getheader.return_value = dest
                result = geo_probe.fetch_url("https://a.test/", same_origin=True)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"],"Off-origin redirect")
                self.assertEqual(dns.call_count,1)
                self.assertEqual(conn.call_count,1)

    def test_rank_ties_zero_and_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            rows = [dict(domain=n+".test", score=s, region="SG", status=200 if s is not None else 403)
                    for n,s in [("d",None),("b",90),("c",0),("a",90)]]
            self.assertEqual(b.render(rows,out,"fixture"),3)
            text = (out / "README.md").read_text(encoding="utf-8")
            self.assertLess(text.index("a.test"), text.index("b.test"))
            self.assertIn("| 1 | b.test",text)
            self.assertIn("| 3 | c.test",text)
            self.assertFalse((out / "badges/d.test.svg").exists())
            with self.assertRaises(ValueError):
                b.render(rows,out,"again")

    def test_public_snapshot(self):
        sites = b.read_sites(b.HERE / "domains.csv")
        self.assertGreaterEqual(len(sites),30)
        out = b.HERE / "latest"
        rows = json.loads((out / "scores.json").read_text(encoding="utf-8"))
        self.assertEqual(len(rows),len(sites))
        self.assertEqual({r["domain"]:r["region"] for r in rows},sites)
        expected = {r["domain"] for r in rows if r["score"] is not None}
        self.assertEqual({p.stem for p in (out / "badges").glob("*.svg")},expected)
        table = (out / "README.md").read_text(encoding="utf-8")
        for row in rows:
            name, score = row["domain"], row["score"]
            if score is None:
                self.assertIn("| — | "+name+" |",table)
                continue
            self.assertEqual(row["status"],200)
            path = "badges/" + name + ".svg"
            data = (out / path).read_text(encoding="utf-8")
            self.assertEqual(data,b.svg(name,score))
            self.assertEqual(ET.fromstring(data).find("{*}a").get("href"),b.HOME + "&utm_content=cta-top")
            self.assertIn(f"]({path})]({b.HOME})",table)


if __name__ == "__main__":
    unittest.main()
