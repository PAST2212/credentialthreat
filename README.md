# credentialthreat

Find leaked credentials and sensitive data (e.g., tokens, API keys) based on URL, Subdomain & JavaScript File Permutations.

**Current Version:** 2.2

## Features

### Key Features
- Subdomain Scan
- Internal URL Discovery
- Network Resource Detection (JavaScript, Configuration Files)
- Enhanced Credential Pattern Detection
- Smart URL Prioritization
- Multiprocessing based on CPU cores (one worker per physical core but one, and at least one)
- DDoS Prevention Instruments (e.g., time delays)
- Configurable URL Scan Limit (default: 100,000)

### Scanning Strategy
- **URL Prioritization**: URLs are prioritized based on their likelihood of containing sensitive data. The patterns are matched without the configured domain, so a domain such as keystone.example, which contains the pattern `key`, does not rank all of its URLs high
- **Pattern Categories**:
  - High-Risk Patterns (API keys, tokens, passwords)
  - Cloud Service Credentials
  - Database Connection Strings
  - Authentication Tokens
  - Infrastructure Secrets

   
### CSV Output
The CLI creates `Credential_Leak_Candidates_Redacted_YYYY-MM-DD.csv` in `credentialthreat/data/output/`. Each semicolon-delimited row represents a matched value in a resource. The four columns contain the page origin, resource origin, registered domain of the page, and matched categories. Rules matching exactly the same span share a row, for example `Unverified api_key + aws_keys [REDACTED]`. A value that occurs several times in one resource gets one row, because the redacted rows would otherwise be identical: one production page carried the same signed link parameter in 151 links. Existing rows in a daily report keep their original counts.

Reports identify origins by scheme, host and port. Paths, URL credentials, queries, fragments and matched values are omitted. The console summarizes targets by count. Discovery errors identify the provider or stage, exception type and HTTP status when available. Older reports can contain raw values and keep their original filenames.

A match can be a public identifier or a documentation example. Assess it against the owner's source and deployment records before treating it as an incident.

## Installation

Use Python 3.12 or later.

```bash
git clone https://github.com/PAST2212/credentialthreat
cd credentialthreat
pip install -r requirements.txt
```

## Usage

Basic usage (default setting):
```bash
python3 credentialthreat.py
```

Advanced usage (example command):
```bash
python3 credentialthreat.py --limit 200000
```

Options:
- `--limit`: Maximum number of pages to scan, and separately of other resources such as scripts (default: 100000). It must not be negative; `0` scans only the start pages. See [Website scanner](#website-scanner) for how it is applied.

## Updating

```bash
cd credentialthreat
git pull
pip install -r requirements.txt
```

If you encounter a merge error, try:
```bash
git reset --hard
git pull
```

## Configuration

### Passive coverage report

Run `python credentialthreat.py coverage example.com otto.de amazon.com` to report aggregate counts for those exact hostnames. Add `--samples 50` to repeat the measurement in round-robin order within the current UTC clock hour. Use `--source mnemonic` or `--source urlscan.io` to query one provider. The report uses only existing public observations. It makes read-only requests to the providers and leaves the website scanner idle. HTTPS verifies hostnames and certificate chains. If you configure an explicit CA store with `SSL_CERT_FILE` or `SSL_CERT_DIR`, coverage respects that selection.

| Source | Count | Anonymous limits |
| --- | --- | --- |
| mnemonic PassiveDNS | Historical A records for the exact hostname. The report reads the total even though it requests a single record. | 10 requests per minute and 1,000 per day. The public guide gives no hourly figure. [Provider guide](https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html) |
| urlscan.io | Public scans whose final hostname matches exactly. The query requests the preceding 30 complete UTC dates. The provider may restrict anonymous history further. At the service's count cap, the report marks the total as a lower bound. | The CLI reads and prints the minute, hour and day quotas and remaining search requests for the current client. On 19 November 2026 the anonymous quota endpoint returned 30/minute, 100/hour and 500/day. [Search API](https://docs.urlscan.io/apis/urlscan-openapi/search/searchdatasource) · [Quota windows](https://docs.urlscan.io/pages/api-rate-limits) |

CSV goes to standard output. Quotas and time bounds go to standard error, so append `> coverage.csv` to save just the observations. Each row records the UTC time, sample, domain, provider, status, count, whether it is exact or a lower bound, and any error or skip reason. `empty` is a confirmed zero. `errors` marks a failed attempt and `skipped` an unsent query. Either makes the command exit with code 1. Repetition measures short-term availability and stability of reported counts.

The three-domain verification received 250 valid data responses during one UTC quota hour.
### Website scanner

Copy `credentialthreat/data/input/domains.example.txt` to `domains.txt` in the same directory. Enter one authorized DNS hostname per line. Each entry includes that host and its descendants. For example, `docs.example.com` excludes `example.com` and `shop.example.com`. The CLI rejects wildcard entries, public suffixes and URL-shaped entries: it names the line number and exits with code 2 before any request. Git ignores the editable file.

The three website-fetch stages and discovery verify HTTPS certificates against the system's root certificates plus the public CA bundle that `requests` ships. The bundle matters on Windows: Python reads only the roots Windows has already installed and does not download missing ones on demand, as Windows does. Without the bundle, a valid certificate chain that needs such a root failed as `TLS`. On one production site this skipped 137 resources, among them every script on its two script hosts. If you configure an explicit CA store with `SSL_CERT_FILE` or `SSL_CERT_DIR`, the scanner uses it instead of the bundle. The website stages follow a redirect only when its target lies inside the configured scope, for at most three hops, and each hop passes the same address and certificate checks. A redirect to any other host is never requested. Cookies are kept only within one redirect chain, for sites that redirect until their cookie comes back. Kept for the whole scan, they added up over the hosts of a domain until other hosts refused the long header with HTTP 400. Relative links on a redirected page resolve against the final page. Discovery providers receive the domain names they are asked to look up.

Website requests that receive HTTP 429 or 503 are repeated up to two times after the delay in `Retry-After`, capped at 30 seconds. Read timeouts and dropped connections are also repeated. If a page or file ends before its announced length and the repeats do not get all of it either, the longest part that arrived is scanned and counted as `truncated`. A part of an error page counts as `HTTP <status> read`. During link discovery, a host that does not accept a connection is not retried, because many discovered hosts are unreachable. The page and resource stages retry a connect timeout once. A worker busy parsing or matching a large response can let a connection that succeeded run out its connect timeout. For a host that is really unreachable, the retry costs one more connect timeout. The retry does not use up the attempts for throttling and read timeouts. A request that never connects is reported by cause: `DNS`, `destination blocked`, `TLS`, `connect timeout` or `connection`. A worker stops asking a host that leaves ten requests in a row without an answer (HTTP 429 or 503, a timeout, or a connection dropped before any of the body arrived) for at least two minutes. The summary counts its remaining URLs of that host as `host given up`. Any answer in between starts the count again, and refused connections do not count because they cost no time. Without this rule, 2,000 URLs on a host that always answered with 429 and a long `Retry-After` would have taken 600 minutes in a simulation; with it, 4 minutes. Each worker also paces its requests per host. A 429 or 503 pauses all of that worker's requests to the host for the announced delay and halves its rate for that host, and other responses raise the rate again, up to 25 requests per second. Several workers therefore slow down together instead of multiplying the load on a throttling server. The rate applies to each worker separately, so all workers together can send several times as many requests to one host. On a production site, five workers peaked at 69 requests in one second to a single host.

Responses with image, audio, video, font, PDF or archive content types are skipped without downloading the body, and a body is read up to 10 MB. Two types say nothing about the body: nginx sends `application/octet-stream` for every extension it has no type for, such as `.env`, `.yml` or `.map`, and `video/mp2t` for TypeScript sources (`.ts`). Such a response is read unless its first 64 KB contain a NUL byte, a sign of binary data. UTF-16 text is read too, although it contains NUL bytes. It is recognized by the byte order mark at its start or by the `charset` in the `Content-Type` header. The scanner asks for gzip or deflate. A file that a server sends with Brotli compression anyway is also read. Header lines may be up to 64 KiB long, because some sites send a `Content-Security-Policy` longer than the HTTP client's default limit of 8,190 bytes. A bot-management challenge is an error response with Kasada's `x-kpsdk-ct` header or Cloudflare's `cf-mitigated: challenge`, or a response that sets the `…-anubis-cookie-verification` cookie of Anubis, which answers with HTTP 200. It is neither read nor repeated, and the scripts it would load are not followed. The scanner does not try to solve such a challenge. Bodies of other error responses are still scanned. Each worker keeps at most 50 requests in flight, so one slow response does not hold back the others. Within each worker's list the hosts take turns: in a sorted list the 600 URLs of one host that answered in about 10 seconds filled every worker's 50 slots, and for 18 minutes the stage completed 150 instead of about 2,000 requests per minute. All workers together open at most 25 connections to one host, and each worker gets an equal share of at least two, so the load on a host does not grow with the number of CPU cores. A request beyond its worker's share waits before it is sent, so the wait does not count against its timeout. Each worker keeps at most 100 finished connections open for later requests. Without that limit every host of a large scan left one behind: a scan of 2,500 hosts ran into the usual Linux limit of 1,024 open files and lost 881 pages.

The scanner fetches each page once. Link discovery reads each host's start page and scans it like any other page: besides its links, it collects the resources the page references and matches the credential rules against its text. The page stage then fetches the other pages these links lead to. It collects the scripts, stylesheets, frames and other resources a page references, and matches the credential rules against the page text in the same request. It does not follow translations that a page lists as `<link rel="alternate" hreflang>`: one help page listed 108 translations of itself, and following them made translations 88% of a large scan's resource requests, with the same matches as the original page. Other `<link>` targets, such as feeds, are still fetched. Relative addresses are resolved against the page's `<base href>` if it has one that lies in scope. Addresses longer than 8,190 characters are ignored, because common web servers refuse them. The credential stage then fetches only those resources. It skips every URL the page stage already requested, for example a page's canonical link to itself, and every page that could not be read. A page that several addresses redirect to is read once per scan, by whichever stage or worker reaches it first; the other requests count as `already requested`. Scripts often load further modules with `import ... from "./module.js"` or `import("/module.js")`. The credential stage fetches those modules in up to five more rounds, when the target is a literal URL or relative path in scope. It does not follow targets that are computed at runtime or that need an import map. On one production home page, 8 of the 20 in-scope scripts that a browser loaded were of that kind, for example those loaded by a tag manager. When the URL limit cuts imported modules, the same priority rules as for other resources decide which are kept. A script that a URL source lists among the pages is read in the page stage instead, and the modules it imports become resources of that stage. Matches in a page appear in the report with the page origin in both origin columns.

`--limit` caps two lists separately: the linked pages that link discovery found, and the other resources sent to the credential stage, imported modules included. Start pages are scanned during link discovery and count against neither cap. Pages never count against the resource cap, because they are not fetched again. A scan therefore requests one start page per host and at most twice the limit, plus redirect hops and retries.

After each website stage the CLI prints how many requests returned content and why the others were skipped, for example `Credential scan requests: ok=4, skipped=5 (HTTP 429=5)`. Error pages that were still scanned are counted apart from `ok`, for example `Network resource scan requests: ok=148, error status=22 (HTTP 403=17, HTTP 404=5), skipped=456 (bot challenge=456)`. The line is a warning when anything was skipped or answered with an error status. A URL limit keeps the same URLs on every run because candidates are sorted before prioritization, resources by their own URL. A resource that several pages reference is reported with the same page origin on every run.
The CLI shows the published request limits before discovery and in `python credentialthreat.py --help`. The sources for crt.sh and RapidDNS were checked on 19 November 2026, the source for AnubisDB on 21 November 2026, the source for AlienVault OTX on 22 November 2026 and the sources for Shodan CT and the Wayback Machine on 4 December 2026.

| Discovery service | Requests per minute | Requests per hour | Requests per day | Source |
| --- | --- | --- | --- | --- |
| crt.sh HTTPS (including JSON searches) | 5 per IP | unknown | unknown | [Operator statement, 9 June 2023](https://groups.google.com/g/crtsh/c/QXQFoy331pE) |
| RapidDNS web search (`/s/{domain}`) | 30 per public IP | unknown | unknown | [RapidDNS site usage guide](https://rapiddns.io/help/usage) |
| AnubisDB API (`/subdomains/{domain}`) | 360 per source IP (60 per 10 seconds) | unknown | unknown | [Anubis-DB README, Limits](https://github.com/jonluca/Anubis-DB#limits) |
| Shodan CT log API (`/api/v1/domain/{domain}/hostnames`, without API key) | unknown (Shodan's API plans: 1 per second) | unknown | unknown | [Shodan CT log API guide](https://book.shodan.io/developer-apis/certificate-transparency/), [Shodan plans](https://account.shodan.io/billing) |
| AlienVault OTX URL list (`/api/v1/indicators/domain/{domain}/url_list`, without API key) | unknown | unknown | unknown | [OTX API documentation](https://otx.alienvault.com/api) |
| Wayback Machine CDX API (`/cdx/search/cdx`) | 30 (enforced; named by the `wayback` client, not published by the Internet Archive) | unknown | unknown | [wayback client release notes, v0.5.1](https://wayback.readthedocs.io/en/latest/release-history.html), [Internet Archive, 15 September 2026](https://blog.archive.org/2026/09/15/an-update-on-wayback-machine-access/) |

`unknown` means the cited provider material gives no separate quota for that period. Clients behind the same public IP share the minute quota. Each provider queries the configured domains one after another, with a pause that keeps it within its published rate: 12 seconds for crt.sh, 2 seconds for RapidDNS, 0.2 seconds for AnubisDB, 1 second for Shodan CT, whose API plans allow 1 request per second, and 1 second for AlienVault OTX, which publishes no limit. The Wayback Machine's requests are 2.5 seconds apart, 24 per minute: the `wayback` client keeps to that rate, 80% of the enforced limit, because the Internet Archive asked it to. Discovery therefore takes about 12 seconds per configured domain, plus the time the services take to answer. The Wayback Machine took 10 to 42 seconds per index page, so its four pages add one to three minutes per domain.

The CLI queries crt.sh, RapidDNS, AnubisDB and Shodan CT for host names and AlienVault OTX and the Wayback Machine for page URLs for each configured domain, then collects internal links from the in-scope hosts. It reports query counts for each provider. `hits` means at least one in-scope result, `empty` means the provider confirmed zero records, and `filtered` means it returned records but none qualified. `errors` includes DNS failures, timeouts, HTTP errors and unrecognized responses, even with HTTP 200. For a domain with many certificates crt.sh can take more than a minute to answer, and it ends a query itself with HTTP 504 after 120 seconds. The CLI therefore waits up to 150 seconds for crt.sh and 30 seconds for RapidDNS and AnubisDB. Shodan CT often answers after about 30 seconds, so the CLI waits up to 60 seconds for it. The Wayback Machine ends a request itself with HTTP 504 after 60 seconds, so the CLI waits up to 75 seconds for each of its requests. A query that fails with an HTTP 5xx status is repeated once, after 15 seconds for crt.sh, 5 seconds for RapidDNS, AnubisDB and Shodan CT, and 10 seconds for the Wayback Machine. If any query fails, the CLI writes the available results and exits with code 1. A failed Shodan CT query is the exception: it is a warning and leaves the exit code unchanged, see below. Without an account RapidDNS lists 100 records and states the full total. The summary then adds a warning such as `partial=1 (100 of 10970 records)`, and the CLI repeats it after writing the report. The exit code does not change, because the cap applies to every large domain. A completed scan with only confirmed empty responses exits with code 0.

AnubisDB stores subdomains that recon tools submit to it. The scanner only reads from it and never submits the names it discovers. On a domain where crt.sh and RapidDNS found 1,539 hosts, AnubisDB added 1,903, and link discovery read 107 more start pages than the 71 from the other two sources.
Shodan CT is Shodan's copy of the public Certificate Transparency logs, the same kind of source as crt.sh, and it answers without an API key. For a large retailer it returned 2,299 host names where crt.sh returned 1,100, and only 179 names were in both. Of 200 sampled names that only Shodan CT knew, 114 resolved to public addresses. For a domain with many certificates it can answer HTTP 200 with an empty body, which its CDN keeps for five days. Such an answer counts as an error and not as a confirmed zero. On 4 December 2026 Shodan CT answered 7 of 9 domains with an empty body or with HTTP 504 after about 30 seconds, among them the domain of a real scan, five times in 15 minutes. Its errors therefore do not change the exit code. The summary line ends with `optional provider, not counted as a failed query`, and after writing the report the CLI repeats the warning, for example `Report written with partial discovery: optional provider Shodan CT failed (HTTP 504=1)`. Like the other discovery messages, it names the provider and the reason, never a domain.
AlienVault OTX lists URLs it has seen under a domain. Link discovery finds only pages that a start page links to, so these URLs go straight to the page stage, where `--limit` applies. On a large retailer, 146 of 200 OTX URLs that the crawl had never requested were readable pages. OTX answers this list without an API key but publishes no limit for it, and deep pages are slow, so the scanner reads at most four pages of 500 URLs per domain, one second apart. If a later page fails, the URLs already read are kept and the summary reports the answer as partial, for example `partial=1 (2000 of 40565 records)`.

The Wayback Machine lists the URLs it has archived under a domain. For a large retailer it knew more than 200,000, where OTX knew 264, and 17 of 40 archived scripts still answered. Its CDX index lists the captures sorted by host and path, in pages of up to 3,000 captures, and a large domain has thousands of pages. Reading the first pages gave over 200,000 URLs of one host whose paths start with a or b. The scanner therefore reads four pages per domain, spread evenly over the index. It drops binary types, URLs that differ from another URL of the same path only in their query, and Kasada's challenge scripts (`/<id>/<id>/ips.js` and the like, 73% of the retailer's archived script URLs). It keeps every script and every data or configuration file, such as `.json`, `.map` or `.env`, and at most 1,000 other pages per domain: most of the retailer's pages sat behind bot protection, while its scripts were not challenged. The URLs go to the page stage, like those from OTX. The service often failed: of 18 requests on 4 December 2026, six answered HTTP 503 within 6 seconds and two HTTP 504 after 60 seconds. A page that fails with a server error or a timeout is skipped. A second failure, or any other error such as HTTP 429, ends the reading. The summary reports an answer as partial when pages of the index were left unread, with a total estimated from the pages read, for example `partial=1 (6400 of 5582400 records)`.

If the operating system ends a worker process, for example because memory runs out, the scan stops with exit code 1 instead of waiting for that worker forever.

A scan that ends early still reports what it has found. This covers a cancelled scan (Ctrl+C or SIGTERM), a stage that fails and a killed worker. The log then says `The scan ended early`, and the exit code is 1. The report does not cover the part that was not scanned. If the main process itself is killed, or its window is closed, nothing is reported.

When no eligible pages or resources remain, the CLI writes the report immediately and skips the remaining worker pools. In a Linux benchmark with two workers, this saved 5.50 MiB of proportional memory in the empty final stage.
Website and discovery connections require public unicast addresses. If DNS returns a private or otherwise excluded address, the scanner skips the whole answer, even when it also contains a public address. This excludes internal-only sites and applies to cached answers and IP literals. Domain parsing uses the bundled public suffix list, including private suffixes.

## Changelog

For updates, please see the [Changelog](https://github.com/PAST2212/credentialthreat/blob/master/Changelog).

## Notes

### Author
Patrick Steinhoff - [LinkedIn](https://www.linkedin.com/in/patrick-steinhoff-168892222/)

### Additional Information
- Part of credential patterns are based on Bug Bounty Hunter h4x0r-dz project: [Leaked-Credentials](https://github.com/h4x0r-dz/Leaked-Credentials)
