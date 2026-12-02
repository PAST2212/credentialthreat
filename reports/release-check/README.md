# Release check with known answers

The [large real-site scans](../large-scans/README.md) had no list of the matches they should have found, and they ran only on Windows. This check used a local lab instead: the real CLI with its real workers scanned local TLS servers that held planted synthetic values, so every lost match could be counted. Only DNS, discovery and the loopback check were replaced. No external site was scanned.

## Setup

- Windows 11 and Python 3.12.3 on 6 physical cores, so 5 workers. `--limit` was 100,000.
- About 2,350 live hosts: 1,800 ordinary ones and 24 special cases, such as malformed references, cookies, redirects, module imports and throttling. Another 400 hosts do not resolve and 20 refuse connections.
- The servers used 200 loopback addresses, because one address runs out of ports on Windows.
- The connection test ran on Linux (WSL) with the default limit of 1,024 open files.

## Before and after

"Before" is `ce1c870` with aiohttp 3.11.10. "After" is `3c61de1` with aiohttp 3.14.5, the last of two runs that gave the same report.

| Measurement | Before | After |
| --- | ---: | ---: |
| Requests (different URLs) | 115,472 (114,689) | 115,907 (115,187) |
| Planted matches found, of 16,610 | 14,238 | 15,210 |
| Peak memory of the process tree | 4,215 MiB | 693 MiB |
| Peak memory of one worker | 831 MiB | 123 MiB |
| Longest `Cookie` header sent | 8,107 bytes | 0 bytes |
| Elapsed, full run | 975 s | 942 s |
| Page stage without a failing host | 480 s | 464 s |
| Page stage with one host whose 300 URLs always answer 503 | 1,242 s | 464 s |
| Linux, 2,500 hosts in one worker: matches found | 1,619 | 2,500 |
| One worker, 40 KB of unclosed tags | 15 s | 1 ms |

Every well-formed case was complete after the fixes. The 1,400 matches that were still missing are the six cases under "Not fixed" that lose 200 each, and the quoted JSON keys below.

## Defects found and fixed

| Defect | Evidence | Commit |
| --- | --- | --- |
| Idle connections were unlimited | A worker kept every connection open for up to 300 s: 1,619 of 2,500 pages read on Linux, 4.2 GB of memory on Windows | `185fba8` |
| One malformed reference or markup declaration discarded a whole page | 200 of 200 matches lost in each of four cases; the page still counted as `ok` | `6cb638c`, `99a288d`, `3c61de1` |
| Some text froze a worker | `html.parser` searched the rest of the text again for every `<`; the replacement reads markup in one pass and found the same 206,077 tags in 1,500 local HTML files | `99a288d` |
| A killed worker left the scan waiting forever | Found by killing a worker during a scan | `6d84c7d` |
| A host that never answers was retried to the end | In a simulation, 2,000 URLs at one always-failing host took 94 minutes or more | `38efea2` |
| Cookies of many hosts added up | 168 of 1,800 matches lost to HTTP 400 for oversized headers | `08ae668` |
| A site could put text into the log through a cookie name | aiohttp logs a cookie name that it rejects | `620999c` |
| Pinned versions did not install on Python 3.13 and later, and some had published vulnerabilities | Checked with `pip install --dry-run` for 3.12 to 3.15 on Windows, Linux and macOS; the suite itself ran only on 3.12 | `9686d0d` |

## Not fixed

- `<base href>`, a trailing blank in a `src`, and `//` inside a path each lose 200 of 200 matches.
- Brotli-encoded scripts, UTF-16 scripts and bodies that end before their `Content-Length` each lose 200 of 200.
- Pages that redirect to one target produce one row each: 200 rows where 10 would do.

## Fixed afterwards

| Measurement | Before (`3c61de1`) | After (`9993e83`) |
| --- | ---: | ---: |
| Planted matches found, of 16,610 | 15,210 | 15,410 |
| Values under quoted JSON keys, of 200 | 0 | 200 |
| Elapsed, full run | 942 s | 942 s |
| Peak memory of the process tree | 693 MiB | 690 MiB |
| Scan cancelled after 250 s: matches reported | 0 | 7,333 |
| Worker killed after 250 s: matches reported | 0 | 7,335 |
| Scan cancelled after 700 s: matches reported | 0 | 14,808 |

- **Quoted keys (`4057089`).** The rule read only unquoted keys, so `{"api_key": "..."}` was never reported. [Benchmark and false alarms](../website-scan-review/README.md#offline-precision-and-recall)
- **Scans that end early (`9993e83`).** A chunk returns its findings only when it ends, so a cancelled or failed scan lost all of them. "Before" is the old design, which writes no report. In one more run, cancelled after 200 s, the server had answered 3,600 pages of ordinary hosts that hold a planted value, and the report held all 3,600. No report of a stopped scan holds a row that the complete scan does not have. The scan stopped 0.2 s after the signal.

## Discarded run

One more run was discarded. For 400 s Windows refused every new connection with error 5 (access denied), and the next run lost nothing. The outage began when a network adapter came up on that PC and ended shortly after it went down. A separate test opened 51,200 connections at 160 per second without a failure, so the limit on idle connections is not the cause. The adapter was not proven to be the cause.
