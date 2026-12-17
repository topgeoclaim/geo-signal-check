"""Read-only APAC benchmark and on-demand badge renderer (Python 3.10+)."""
import argparse
import csv
import json
from html import escape
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from geo_probe import inspect_site

HOME = "https://topgeoclaim.com/?utm_source=github&utm_medium=readme&utm_campaign=tgc-badge-loop-1218"
HERE = Path(__file__).resolve().parent / "benchmarks"
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"


def host(name):
    if len(name) > 253 or not re.fullmatch(rf"(?:{LABEL}\.)+[a-z]{{2,63}}", name):
        raise ValueError("Expected a lowercase public DNS hostname without a path")
    return name


def read_sites(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
    if not rows or rows[0] != ["domain", "region"] or not 1 <= len(rows)-1 <= 100:
        raise ValueError("Expected domain,region and 1–100 sites")
    sites = {}
    for name, region in rows[1:]:
        if name in sites or not re.fullmatch("[A-Z]{2}", region):
            raise ValueError("Duplicate domain or invalid region")
        sites[host(name)] = region
    return sites


def measure(name):
    url = f"https://{host(name)}/"
    try:
        result = inspect_site(url, timeout=5, total_timeout=18, same_origin=True)
    except (ValueError, OSError):
        return {"domain": name, "score": None, "status": 0, "reason": "unavailable"}
    status = result["http_status"]
    usable = status == 200 and result["homepage_html"] and result["signals"]["title_present"]
    return dict(domain=name, status=status, checked=result["checked_at_utc"],
                score=result["technical_readiness_score"] if usable else None,
                reason="" if usable else "no eligible HTML",
                gaps=[gap["code"] for gap in result["gaps"]] if usable else [])


def svg(name, score):
    host(name)
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("Badge requires a measured integer score from 0 to 100")
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="224" height="32" viewBox="0 0 224 32" role="img" aria-labelledby="title">
  <title id="title">{name} · AI-Search Ready {score}/100 · technical signals only</title>
  <a href="{escape(HOME + '&utm_content=cta-top')}" target="_top">
    <rect width="224" height="32" rx="7" fill="#1B303C"/>
    <path d="M152 0H217Q224 0 224 7V25Q224 32 217 32H152Z" fill="#CBDDE9"/>
    <path fill="#FD802E" d="M16 6L19 13L26 16L19 19L16 26L13 19L6 16L13 13Z"/>
    <g font-family="Verdana,Arial,sans-serif" font-weight="bold" font-size="12" text-anchor="middle">
      <text fill="white" x="88" y="21">AI-Search Ready</text>
      <text fill="#233D4C" x="188" y="21">{score}/100</text>
    </g>
  </a>
</svg>
'''


def render(rows, out, stamp):
    if out.exists() and any(out.iterdir()):
        raise ValueError("Use an empty folder for a new snapshot")
    badges = out / "badges"
    badges.mkdir(parents=True, exist_ok=True)
    rows = sorted(rows, key=lambda r: (r["score"] is None, -(r["score"] or 0), r["domain"]))
    count = sum(r["score"] is not None for r in rows)
    lines = ["# APAC · AI-search technical signals", "",
             f"{stamp} UTC · {count} of {len(rows)} homepages scored. Ties share a rank.", "",
             "One observation per host. Availability and crawl policies can vary by time and location.",
             "Scores count observable signals only. They cannot predict search position or citations.", "",
             "| Rank | Domain | Region | Score | AI-Search Ready |",
             "| ---: | :--- | :---: | ---: | :--- |"]
    last = rank = None
    for index, row in enumerate(rows, 1):
        name, score = host(row["domain"]), row["score"]
        region = row["region"]
        path = f"badges/{name}.svg"
        if score is None:
            note = f"HTTP {row['status']}" if row["status"] else "Unavailable"
            lines.append(f"| — | {name} | {region} | — | {note} · unranked |")
            continue
        if score != last:
            last, rank = score, index
        (out / path).write_text(svg(name, score), encoding="utf-8", newline="\n")
        badge = f"[![AI-Search Ready {score}/100]({path})]({HOME})"
        lines.append(f"| {rank} | {name} | {region} | {score} | {badge} |")
    lines.extend(["", "Unranked means no eligible HTTP 200 HTML page with a title was observed.",
                  "See [machine-readable observations](scores.json) for individual checks.", "",
                  f"[Discuss a site check with TopGEOClaim]({HOME})", ""])
    (out / "README.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    (out / "scores.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--badge", type=host, metavar="HOST", help="Probe one host and print SVG")
    parser.add_argument("--out", type=Path, default=Path("report"))
    args = parser.parse_args()
    if args.badge:
        result = measure(args.badge)
        if result["score"] is None:
            parser.error("Homepage unavailable or ineligible. No badge generated.")
        print(svg(args.badge, result["score"]), end="")
        return
    sites = read_sites(HERE / "domains.csv")
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = [dict(r, region=sites[r["domain"]]) for r in pool.map(measure, sites)]
    count = render(rows, args.out, stamp)
    print(f"Scored {count}/{len(rows)}. See {args.out / 'README.md'}")
    if not count:
        raise SystemExit("No eligible homepages")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    main()
