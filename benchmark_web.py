"""Generate the offline APAC benchmark pages (Python 3.10+, standard library)."""

import argparse
from datetime import datetime
from html import escape
import json
from pathlib import Path
import sys
from urllib.parse import quote

from benchmark import HOME, host


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "benchmarks/latest/scores.json"
OUTPUT = ROOT / "benchmarks/web"

# One definition supplies the method, table labels and lookup explanations.
CHECKS = {
    "AI_CRAWLERS_DISALLOWED": {
        "label": "AI crawler access blocked", "points": 25,
        "meaning": "The public crawl rules explicitly block a checked AI crawler at the site root.",
    },
    "MISSING_JSONLD_SCHEMA": {
        "label": "Structured data missing", "points": 25,
        "meaning": "No JSON-LD structured data was found. This is labelled information that helps machines read a page.",
    },
    "MISSING_LLMS_TXT": {
        "label": "llms.txt missing or invalid", "points": 15,
        "meaning": "No eligible llms.txt was found. This text file offers guidance and links for AI tools.",
    },
    "MISSING_SITEMAP_XML": {
        "label": "Sitemap missing", "points": 15,
        "meaning": "No sitemap.xml was available. A sitemap lists pages for automated readers.",
    },
    "MISSING_META_DESCRIPTION": {
        "label": "Page description missing", "points": 10,
        "meaning": "No meta description was found. This is a short page summary in the HTML.",
    },
}

SCOPE = (
    "This counts public machine-readable signals only, on one date. "
    "It is not a rating of the organisation or its services, and does not predict "
    "search position or citations. Listing is not an endorsement."
)

STYLE = """
:root { color-scheme: light; color: #233D4C; background: #F7EEE3;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 16px; line-height: 1.6; }
* { box-sizing: border-box; }
body { margin: 0; }
[hidden] { display: none !important; }
.wrap { width: min(100% - 2rem, 72rem); margin-inline: auto; }
a { color: #1B303C; text-underline-offset: .2em; overflow-wrap: anywhere; }
a:hover { text-decoration-thickness: 2px; }
a, button, select, input { min-height: 44px; }
nav a, footer a, th a, noscript a { display: inline-flex; align-items: center; }
:focus-visible, [tabindex="-1"]:focus { outline: 3px solid #355365; outline-offset: 4px; }
.skip { position: absolute; top: .5rem; left: 1rem; padding: .6rem;
  background: #F7EEE3; transform: translateY(-200%); z-index: 1; }
.skip:focus { transform: none; }
nav { padding-block: 1rem; border-bottom: 1px solid #355365; }
header { padding-block: 2.5rem 1.5rem; border-bottom: 5px solid #FD802E; }
h1 { font-size: clamp(2rem, 5vw, 3.5rem); line-height: 1.15; letter-spacing: -.035em;
  margin: 0 0 1rem; font-weight: 650; }
h2 { font-size: 1.5rem; line-height: 1.3; margin-block: 2rem 1rem; }
h3 { font-size: 1.125rem; }
p { max-width: 76ch; }
.intro { font-size: 1.125rem; }
.scope { border-left: 3px solid #355365; padding-left: 1rem; }
.note, footer { font-size: .875rem; }
.snapshot { font-weight: 600; }
.controls { margin-block: 1.5rem; display: flex; flex-wrap: wrap; align-items: center; gap: .75rem; }
label { font-weight: 600; }
input, select, button { font: inherit; border: 1px solid #355365; border-radius: .2rem;
  padding: .6rem .75rem; max-width: 100%; }
input, select { color: #233D4C; background: #F7EEE3; }
button { color: #F7EEE3; background: #233D4C; cursor: pointer; padding-inline: 1.25rem; }
button:hover { background: #1B303C; }
table { width: 100%; border-collapse: collapse; margin-block: 1rem 2rem; }
caption { text-align: left; font-weight: 600; padding-block: .75rem; }
th, td { padding: .65rem .75rem; text-align: left; vertical-align: top; border-bottom: 1px solid #355365;
  overflow-wrap: anywhere; }
thead { background: #CBDDE9; }
thead th { font-weight: 650; white-space: nowrap; }
tbody th { font-weight: 500; }
.rank, .score { font-variant-numeric: tabular-nums; white-space: nowrap; }
.score { font-weight: 650; }
.unscored-title th { background: #CBDDE9; padding-block: 1rem; }
.cell-label { display: none; }
.method { border-top: 1px solid #355365; padding-bottom: 2rem; }
.checks { padding-left: 1.25rem; max-width: 76ch; }
.checks li { margin-block: .75rem; }
.lookup-form { max-width: 42rem; margin-block: 2rem; }
.lookup-form label { display: block; margin-bottom: .5rem; }
.entry { display: flex; flex-wrap: wrap; gap: .75rem; }
.entry input { flex: 1 1 18rem; min-width: 0; width: 100%; }
#result { margin-block: 2rem 3rem; border-top: 1px solid #355365; overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: minmax(6rem, 8rem) minmax(0, 1fr); gap: .5rem 1rem; max-width: 42rem; }
dt { font-weight: 600; }
dd { margin: 0; }
code { font-size: 1em; white-space: pre-wrap; overflow-wrap: anywhere; }
.command { background: #CBDDE9; padding: 1rem; }
footer { border-top: 1px solid #355365; padding-block: 1.5rem 2rem; margin-top: 2rem; }
/* Whole words on wide screens: a column is never narrower than its longest word. */
@media (min-width: 44.01rem) { th, td { vertical-align: middle; } th, td, th a { overflow-wrap: break-word; } }
@media (max-width: 44rem) {
  header { padding-top: 1.5rem; }
  table, tbody, tr, th, td { display: block; }
  caption { display: block; }
  thead { position: absolute; width: 1px; height: 1px; padding: 0;
    overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  tbody tr { padding-block: .75rem; border-bottom: 1px solid #355365; }
  tbody th, tbody td { border: 0; padding: .2rem .5rem; }
  .cell-label { display: inline; font-weight: 600; }
  .unscored-title { padding: 0; }
  .unscored-title th { padding: .75rem .5rem; }
}
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after { scroll-behavior: auto !important; animation: none !important; transition: none !important; }
}
""".strip()

FILTER_SCRIPT = """
"use strict";
const filter = document.getElementById("region");
const rows = Array.from(document.querySelectorAll("tr[data-region]"));
function filterRows() {
  let count = 0;
  let unscored = 0;
  for (const row of rows) {
    row.hidden = filter.value !== "" && row.dataset.region !== filter.value;
    if (!row.hidden) {
      count += 1;
      if (row.dataset.scored === "no") unscored += 1;
    }
  }
  const unscoredHeading = document.getElementById("unscored-heading");
  if (unscoredHeading) unscoredHeading.hidden = unscored === 0;
  document.getElementById("filter-count").textContent =
    count + " of " + rows.length + " sites shown. Ranks are for the whole sample.";
}
filter.addEventListener("change", filterRows);
document.getElementById("region-controls").hidden = false;
filterRows();
""".strip()

LOOKUP_SCRIPT = r"""
"use strict";
const snapshot = JSON.parse(document.getElementById("snapshot-data").textContent);
const input = document.getElementById("domain");
const result = document.getElementById("result");
const byDomain = new Map(snapshot.rows.map(row => [row.domain, row]));

function normalise(value) {
  let name = value.trim().toLowerCase();
  if (!name) return {error: "empty"};
  if ([...name].some(char => char.charCodeAt(0) <= 32 || char.charCodeAt(0) === 127 || char === String.fromCharCode(92))) return {error: "invalid"};
  if (/^https?:\/\//.test(name)) {
    const match = name.match(/^https?:\/\/([^/?#]+)(?:[/?#][\s\S]*)?$/);
    if (!match) return {error: "invalid"};
    name = match[1];
  }
  name = name.replace(/\.$/, "");
  const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  const valid = new RegExp("^(?:" + label + "\\.)+[a-z]{2,63}$");
  if (name.length > 253 || !valid.test(name)) return {error: "invalid"};
  return {host: name};
}

function add(tag, text, parent = result) {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.appendChild(element);
  return element;
}

function syncHash(value) {
  const next = value ? "#" + encodeURIComponent(value) : "";
  if (location.hash !== next) {
    // Update the local address without rerendering away the matched-entry note.
    history.replaceState(null, "", location.href.split("#")[0] + next);
  }
}

function show(value, updateHash = true) {
  result.replaceChildren();
  const parsed = normalise(value);
  if (parsed.error) {
    add("h2", parsed.error === "empty" ? "Enter a domain" : "Check the domain format");
    add("p", parsed.error === "empty"
      ? "Type a domain or choose one from the suggestions, then select Look up."
      : "Use a public domain such as www.edb.gov.sg, or an HTTP or HTTPS URL. Leave out credentials and port numbers.");
    if (updateHash) syncHash("");
    return;
  }
  const name = parsed.host;
  const alternative = name.startsWith("www.") ? name.slice(4) : "www." + name;
  const row = byDomain.get(name) || byDomain.get(alternative);
  if (updateHash) syncHash(row ? row.domain : name);
  if (!row) {
    add("h2", "Not in this sample: " + name);
    add("p", "This page holds only the " + snapshot.rows.length + " listed sites and makes no live check. Choose a listed domain or run this command yourself for a separate live check:");
    const command = add("p", "");
    command.className = "command";
    add("code", "python geo_probe.py https://" + name + " --pretty", command);
    return;
  }
  add("h2", row.domain);
  if (value.trim() !== row.domain) {
    add("p", "Matched snapshot entry " + row.domain + ". You entered: " + value.trim());
  }
  const details = add("dl", "");
  function detail(label, text) {
    add("dt", label, details);
    add("dd", text, details);
  }
  detail("Score", row.score === null ? "Not scored" : row.score + " / 100");
  detail("Rank", row.rank === null ? "Unranked" : String(row.rank) + " (whole sample; ties share a rank)");
  detail("Region", row.region);
  detail("Checked", row.checked.slice(0, 10) + ", " + row.checked.slice(11, 16) + " UTC");
  if (row.score === null) {
    add("p", "This homepage could not be scored in this observation. " +
      (row.status === 0 ? "Unavailable (status 0)." : "HTTP status " + row.status + ".") +
      " No eligible HTTP 200 HTML homepage with a title was observed. This is not a finding of fault with the site.");
    return;
  }
  add("h3", "What was missing");
  if (!row.gaps.length) {
    add("p", "None of the five checked signals was missing. No points were deducted.");
  } else {
    const list = add("ul", "");
    list.className = "checks";
    for (const code of row.gaps) {
      const check = snapshot.checks[code];
      add("li", check.label + ": " + check.meaning + " Cost: " + check.points + " points.", list);
    }
  }
  const deduction = row.gaps.reduce((sum, code) => sum + snapshot.checks[code].points, 0);
  add("p", "100 minus " + deduction + " points: " + row.score + " / 100.");
}

function readHash() {
  if (location.hash === "#main") return;
  let value;
  try { value = decodeURIComponent(location.hash.slice(1)); }
  catch { value = "%invalid"; }
  input.value = value;
  show(value);
}
document.getElementById("lookup-form").addEventListener("submit", event => {
  event.preventDefault();
  show(input.value);
  result.focus();
});
document.querySelector(".skip").addEventListener("click", event => {
  event.preventDefault();
  document.getElementById("main").focus();
});
// Without a script the form could not answer, so it appears here.
document.getElementById("lookup-form").hidden = false;
result.hidden = false;
window.addEventListener("hashchange", readHash);
if (location.hash) readHash();
""".strip()


def script_json(value):
    """JSON in a raw-text HTML script element must not contain a literal '<'."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    for char, escaped in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"),
                          ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        text = text.replace(char, escaped)
    return text


def prepare(rows):
    """Validate observations and add competition ranks without changing the source."""
    if not rows:
        raise ValueError("The snapshot is empty")
    prepared, names, dates = [], set(), set()
    for row in rows:
        name = host(row["domain"])
        if name in names:
            raise ValueError("Duplicate snapshot domain")
        names.add(name)
        score, status = row["score"], row["status"]
        if type(status) is not int or not 0 <= status <= 599:
            raise ValueError("Invalid HTTP status")
        if score is not None and (type(score) is not int or not 0 <= score <= 100 or status != 200):
            raise ValueError("A scored row requires HTTP 200 and an integer score from 0 to 100")
        checked = row["checked"]
        stamp = datetime.fromisoformat(checked.replace("Z", "+00:00"))
        if stamp.utcoffset() is None or stamp.utcoffset().total_seconds() != 0:
            raise ValueError("Checked dates must be in UTC")
        dates.add(stamp.date().isoformat())
        gaps = row.get("gaps", [])
        for code in gaps:
            if code not in CHECKS:
                raise ValueError(f"Unknown gap code: {code!r}")
        if len(gaps) != len(set(gaps)):
            raise ValueError("Duplicate gap code")
        if score is not None and score != max(0, 100 - sum(CHECKS[g]["points"] for g in gaps)):
            raise ValueError(f"Score does not match deductions for {name}")
        prepared.append(dict(domain=name, region=str(row["region"]), score=score,
                             status=status, checked=checked, gaps=list(gaps), rank=None))
    if len(dates) != 1:
        raise ValueError("Expected one snapshot date")
    prepared.sort(key=lambda r: (r["score"] is None, -(r["score"] or 0), r["domain"]))
    last = rank = None
    for index, row in enumerate(prepared, 1):
        if row["score"] is not None:
            if row["score"] != last:
                last, rank = row["score"], index
            row["rank"] = rank
    return prepared, next(iter(dates))


def method():
    items = "\n".join(
        f'<li><strong>{escape(c["label"])}: {c["points"]} points.</strong> {escape(c["meaning"])}</li>'
        for c in CHECKS.values()
    )
    return f'''<section class="method" aria-labelledby="method-title">
<h2 id="method-title">How the score works</h2>
<p>Start at 100 points. Subtract the points below for each missing signal or blocked crawler. The score cannot go below zero.</p>
<ul class="checks">{items}</ul>
<p class="note">Only HTTP 200 HTML homepages with a title are scored. A successful response can still be a challenge page. Public files are checked for availability, not full validity. An eligible llms.txt needs HTTP 200, a text/plain or text/markdown type, at least 20 characters and no HTML document markup at the start. Region labels describe the sample, not hosting location. Availability and crawl rules can vary by time and location.</p>
</section>'''


def page(title, intro, date, count, total, nav, body, scripts):
    return f'''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; form-action 'none'; base-uri 'none'">
<title>{escape(title)} | APAC benchmark</title>
<style>{STYLE}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<div class="wrap">
<nav aria-label="Pages">{nav}</nav>
<main id="main" tabindex="-1">
<header>
<h1>{escape(title)}</h1>
<p class="intro">{escape(intro)}</p>
<p class="scope">{escape(SCOPE)}</p>
<p class="snapshot">Snapshot: <time datetime="{escape(date, quote=True)}">{escape(date)}</time> (UTC). {count} of {total} homepages scored.</p>
</header>
{body}
</main>
<footer><a href="{escape(HOME, quote=True)}">TopGEOClaim</a></footer>
</div>
{scripts}
</body>
</html>
'''


def render(rows):
    rows, date = prepare(rows)
    total = len(rows)
    count = sum(r["score"] is not None for r in rows)
    table_rows = []
    unscored_heading = False
    for row in rows:
        name, score = row["domain"], row["score"]
        if score is None and not unscored_heading:
            table_rows.append('</tbody><tbody role="rowgroup">')
            table_rows.append('<tr id="unscored-heading" class="unscored-title" role="row"><th colspan="5" scope="rowgroup" role="rowheader">Not scored, unranked</th></tr>')
            unscored_heading = True
        gaps = "; ".join(CHECKS[g]["label"] for g in row["gaps"]) or "None of the five checked signals"
        if score is None:
            gaps = ("Unavailable (status 0)" if row["status"] == 0 else f'HTTP status {row["status"]}') + "; could not be scored"
        table_rows.append(f'''<tr data-region="{escape(row['region'], quote=True)}" data-scored="{'no' if score is None else 'yes'}" role="row">
<td class="rank" role="cell"><span class="cell-label" aria-hidden="true">Rank: </span>{row['rank'] if score is not None else 'Unranked'}</td>
<th scope="row" role="rowheader"><span class="cell-label" aria-hidden="true">Domain: </span><a href="lookup.html#{escape(quote(name, safe=''), quote=True)}">{escape(name)}</a></th>
<td role="cell"><span class="cell-label" aria-hidden="true">Region: </span>{escape(row['region'])}</td>
<td class="score" role="cell"><span class="cell-label" aria-hidden="true">Score: </span>{str(score) + ' / 100' if score is not None else 'Not scored'}</td>
<td role="cell"><span class="cell-label" aria-hidden="true">What was missing: </span>{escape(gaps)}</td>
</tr>''')
    options = ''.join(f'<option value="{escape(r, quote=True)}">{escape(r)}</option>' for r in sorted({r['region'] for r in rows}))
    table = '\n'.join(table_rows)
    leaderboard = f'''<section aria-labelledby="table-title">
<h2 id="table-title">The sample</h2>
<div id="region-controls" class="controls" hidden>
<label for="region">Region</label>
<select id="region"><option value="">All regions</option>{options}</select>
<span id="filter-count" role="status" aria-live="polite" aria-atomic="true"></span>
</div>
<p class="note">Ties share a rank. Ranks stay the same when filtered. Select a domain to see its checks.</p>
<table role="table">
<caption>APAC homepage signals, {escape(date)}. Scores out of 100.</caption>
<thead role="rowgroup"><tr role="row"><th scope="col" role="columnheader">Rank</th><th scope="col" role="columnheader">Domain</th><th scope="col" role="columnheader">Region</th><th scope="col" role="columnheader">Score</th><th scope="col" role="columnheader">What was missing</th></tr></thead>
<tbody role="rowgroup">{table}</tbody>
</table>
<p class="note">Not scored means no eligible HTTP 200 HTML homepage with a title was observed. Status 0 means unavailable. These entries have no score or rank. This is not a finding of fault with a site.</p>
</section>
{method()}'''
    suggestions = ''.join(f'<option value="{escape(r["domain"], quote=True)}"></option>' for r in rows)
    lookup = f'''<form id="lookup-form" class="lookup-form" hidden>
<label for="domain">Domain or URL</label>
<div class="entry"><input id="domain" type="text" list="domains" aria-describedby="input-help" autocomplete="off" autocapitalize="none" spellcheck="false"><button type="submit">Look up</button></div>
<datalist id="domains">{suggestions}</datalist>
<p id="input-help" class="note">Use a domain or an HTTP or HTTPS URL. The www prefix is optional. Nothing typed leaves this browser. No live check, storage or network request is made.</p>
</form>
<noscript><p>Domain lookup needs JavaScript. Read all results on the <a href="index.html">leaderboard</a>.</p></noscript>
<section id="result" aria-label="Lookup result" aria-live="polite" aria-atomic="true" tabindex="-1" hidden><h2>Find a snapshot entry</h2><p>Enter a domain above to see its recorded signals.</p></section>
{method()}'''
    return {
        "index.html": page("APAC benchmark leaderboard", "Compare the public homepage signals recorded for this APAC sample.", date, count, total,
                           '<a href="lookup.html">Look up a domain</a>', leaderboard, f'<script>{FILTER_SCRIPT}</script>'),
        "lookup.html": page("Look up a domain", "Find one domain in the same APAC snapshot as the leaderboard.", date, count, total,
                            '<a href="index.html">Leaderboard</a>', lookup,
                            '<script id="snapshot-data" type="application/json">' + script_json(dict(rows=rows, checks=CHECKS)) + '</script>\n<script>' + LOOKUP_SCRIPT + '</script>'),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if either checked-in page differs")
    args = parser.parse_args(argv)
    pages = render(json.loads(SOURCE.read_text(encoding="utf-8")))
    if args.check:
        different = [name for name, text in pages.items()
                     if not (OUTPUT / name).is_file() or (OUTPUT / name).read_bytes() != text.encode("utf-8")]
        if different:
            print("Pages differ or are missing: " + ", ".join(different), file=sys.stderr)
            return 1
        print("Both benchmark pages match the snapshot.")
        return 0
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for name, text in pages.items():
        (OUTPUT / name).write_bytes(text.encode("utf-8"))
    print("Wrote benchmarks/web/index.html and benchmarks/web/lookup.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
