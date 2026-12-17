# Contributing

Use a feature branch and open a pull request. Say which observable check changes and include an offline regression test. Never paste credentials, raw responses, personal information or customer documents.

## Local checks

Use Python 3.10 or later. Run `python -B -m unittest discover -s tests -v`. No packages or network access are required for the tests. After any intended change, regenerate the manifest with `python -B checksums.py` and inspect the diff. On Linux verify with `sha256sum -c SHA256SUMS.txt`.

## Benchmark entries

Propose a public Singapore or Asia-Pacific website in `benchmarks/domains.csv`. Use one lowercase hostname and a two-letter region code. No paths, IP literals, redirects to other hosts, accounts or private systems. Explain the region and why an anonymous GET of the homepage and public metadata files is appropriate. Respect site terms and crawl restrictions. For corrections or removal, supply the public host only.

A maintainer checks each proposed entry before merging. Pull requests do not run public probes. To refresh an approved list, run `python -B benchmark.py --out report` in a clean workspace or use the scheduled artifact. Review missing observations and badge links, then replace the snapshot as a complete set in a separate pull request. Never carry an old badge into a new snapshot for an unavailable domain. Recheck the manifest after staging the snapshot.

## Safety

Keep jobs that read public pages separate from jobs with comment permissions. Do not run pull request code in the welcome job. Never disable address validation, TLS verification, redirect checks or time limits. Report security concerns privately to the maintainers.
