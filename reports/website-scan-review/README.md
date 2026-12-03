# Website scan review

## How the current scan works

The CLI combines configured domains with in-scope hostnames from crt.sh and RapidDNS. It fetches page links, selects web resources, then examines response text using keyword-and-assignment rules and three existing format-specific rules. The scanner reads HTTP response text without executing JavaScript. A match records a candidate. It cannot establish who owns a value, whether it grants access, or whether a public identifier belongs in client code.

The general rule looks for a named field and a quoted value. Separate rules recognize JWT-shaped text, a private-key block, and an AWS access-key identifier. An identifier alone does not establish access. These independent rules can describe the same text, which matters when counting findings.

## Offline precision and recall

Run `python tests/measure_rules.py` from the checkout. The benchmark scores the matcher on 39 synthetic HTML responses (40 since a later false-positive page, below). It bypasses discovery and HTTP. Before measuring, the author labeled 31 rule occurrences by rule, page and exact half-open source span. Of these, 24 simulate findings the owner wants to review and seven represent deliberately published examples. A position labeled for two rules contributes once to each. A duplicate cannot claim a second true positive. Precision is TP / (TP + FP), recall is TP / (TP + FN), and an empty denominator prints `n/a`.

**Owner-review results.** Before and after use the same pages and annotations. FP and FN page names refer to the current matcher. The command also prints their character offsets.

| Rule | TP / FP / FN before → after | Precision before → after | Recall | Remaining FP pages | Remaining FN pages |
| --- | --- | --- | --- | --- | --- |
| Assignment | 8 / 5 / 2 → 8 / 3 / 2 | 61.5% → 72.7% | 80.0% | `assignment-guide`, `public-key-help`, `mixed-config` | `json-config`, `mixed-config` |
| JWT | 4 / 2 / 0 → 4 / 2 / 0 | 66.7% → 66.7% | 100% | `jwt-manual`, `mixed-script` | None |
| Private-key block | 5 / 3 / 0 → 5 / 1 / 0 | 62.5% → 83.3% | 100% | `pem-manual` | None |
| AWS key identifier | 5 / 1 / 0 → 5 / 1 / 0 | 83.3% → 83.3% | 100% | `id-manual` | None |
| All rule occurrences | 22 / 11 / 2 → 22 / 7 / 2 | 66.7% → 75.9% | 91.7% | | |

**Format recognition.** Counting published examples as correctly recognized formats gives 11/0/2 for assignment, 6/0/0 for JWT, 6/0/0 for private-key blocks and 6/0/0 for AWS identifiers (TP/FP/FN after). All four previous format false alarms disappeared. The debug setting triggered two of them (`debug-option`, `mixed-script`). In the other two, PEM opening and closing labels disagreed (`pem-crossed-a`, `pem-crossed-b`). All four cases failed against the redacted worker before the fixes.

The two missed assignments are in JSON configuration. In `mixed-config`, a correctly recognized documentation example and a missed review-worthy value occur at different positions. They count as one FP and one FN for owner review. Some example and review pages have byte-identical HTML, so response text alone cannot distinguish their intended use. The fixtures use inert placeholders and a small selection of field names. These figures describe this fixed corpus only. The corpus file had SHA-256 `057b87194f80afb7262143fd316dbe9c7f02a2565e439908b53614a7277be45a` with LF line endings at both measurements.

Later pages hold no target. Each reproduces a false positive from a production site, and each scored as one until the rule changed:

- `next-property`: the assignment rule ran from `withCredentials` across a comma into the next property's value, until its separator stopped admitting commas.
- `id-presigned-url`: the AWS rule matched the access key ID in the `X-Amz-Credential` parameter of a presigned S3 URL, which is made to be handed out. The rule now skips an ID that directly follows `X-Amz-Credential=` or its URL-encoded form.
- `cors-keyword`: the assignment rule matched the CORS mode `use-credentials` assigned to `withCredentials`. Like `same-origin`, this value is now excluded.

- `jwt-shaped-link-parameter`: the JWT rule matched a signed link parameter whose first segment is base64url JSON `{"v":"1"}`. On one production page the same parameter appeared in up to 624 links. A JWS or JWE header always contains `"alg"`, so the rule now requires one of its three base64url encodings in the first segment.

With these pages the corpus file has SHA-256 `29169faef32466a4f5660e40dd075b2ce31c0408260d8b591b7b81a55b475dc5` with LF line endings (40 responses), and every score above is unchanged.

**Quoted keys.** The assignment rule now also matches a quoted key, as in JSON. The two missed assignments above are found, so assignment recall is 100%. Two pages were added:

- `json-translation`: a translation file that holds the word "Authentication" under the key `auth_token_label`. The rule matches it. This is a new false alarm that quoted keys bring.
- `choice-expression`: `valid ? "certificate" : "thumbprint"` is a choice, not a key. The rule skips it. In 19,045 public JavaScript, JSON and HTML files (518 MB of programs and browser extensions), quoted keys would have added five matches, all of this form.

| Assignment rule | TP / FP / FN before | After | Precision | Recall |
| --- | --- | --- | --- | --- |
| Owner review | 8 / 3 / 2 | 10 / 4 / 0 | 72.7% to 71.4% | 80.0% to 100% |
| Format recognition | 11 / 0 / 2 | 13 / 1 / 0 | 100% to 92.9% | 84.6% to 100% |

The final rule added none of them. The "before" scores are those of the earlier rule on the earlier 40 pages. The other rules are unchanged. With these pages the corpus file has SHA-256 `4e28b8239f051382d3f07af0210437527c020cc3c5f0ddaeb8c6a8e636c26ca9` with LF line endings (42 responses).

**EC and OpenSSH keys.** The private-key rule now also matches `EC PRIVATE KEY` and `OPENSSH PRIVATE KEY` blocks. Five pages were added:

- `pem-ec` and `pem-openssh` each hold one key to find. The earlier rule missed both.
- `pem-crossed-ec` and `pem-crossed-openssh` open with one key type and close with another. The rule skips them.
- `pem-ec-public` holds an `EC PUBLIC KEY` block. The rule skips it.

| Private-key rule, same 47 pages | TP / FP / FN before | After | Precision | Recall |
| --- | --- | --- | --- | --- |
| Owner review | 5 / 1 / 2 | 7 / 1 / 0 | 83.3% to 87.5% | 71.4% to 100% |
| Format recognition | 6 / 0 / 2 | 8 / 0 / 0 | 100% | 75.0% to 100% |

The other rules are unchanged. With these pages the corpus file has SHA-256 `cf87973d1e0e33fbeb83ac4306bdfc5d6f485b5c81128bc6f0fc90fa4425c4e3` with LF line endings (47 responses).

**Keys inside a string.** JSON and JavaScript strings write a line break as `\n` or `\r\n`. The private-key rule now accepts these two forms, for every key type it knows. No other backslash is accepted. Seven pages were added:

- `pem-json`, `pem-json-ec` and `pem-js-crlf` each hold one key to find. The earlier rule missed all three.
- `pem-json-crossed` opens with one key type and closes with another. The rule skips it.
- `pem-json-public` holds a public key. The rule skips it.
- `pem-js-regex` and `pem-js-template` hold code that handles keys, but no key. The rule skips both.

| Private-key rule, same 54 pages | TP / FP / FN before | After | Precision | Recall |
| --- | --- | --- | --- | --- |
| Owner review | 7 / 1 / 3 | 10 / 1 / 0 | 87.5% to 90.9% | 70.0% to 100% |
| Format recognition | 8 / 0 / 3 | 11 / 0 / 0 | 100% | 72.7% to 100% |

One key gives one row: the assignment rule does not match the same value. A complete Google Cloud key file gives two rows, both named `private_key`. The second one is the key's ID in the field `private_key_id`, which the assignment rule already reported before.

The other rules are unchanged. With these pages the corpus file has SHA-256 `208ac5efb578dadeaf27f5ba138023516adc2852caee8dc09e36dffa90319d5a` with LF line endings (54 responses).

**Keys in JSON from PHP.** PHP's `json_encode` writes `/` as `\/` by default, and most long keys contain a `/`. The private-key rule now accepts `\/`, too. Any other backslash still ends the match. Three pages were added:

- `pem-php-json` holds one key to find. The earlier rule missed it.
- `pem-php-json-crossed` opens with one key type and closes with another. The rule skips it.
- `pem-js-regex-class` holds a search pattern that contains `\/`, but no key. The rule skips it.

| Private-key rule, same 57 pages | TP / FP / FN before | After | Precision | Recall |
| --- | --- | --- | --- | --- |
| Owner review | 10 / 1 / 1 | 11 / 1 / 0 | 90.9% to 91.7% | 90.9% to 100% |
| Format recognition | 11 / 0 / 1 | 12 / 0 / 0 | 100% | 91.7% to 100% |

The other rules are unchanged. The corpus file now has SHA-256 `65f75db591228b41a7142e1b4038835e10f0d436cda469b3a3f83273fd245e39` with LF line endings (57 responses).

## Verified defects and changes

| Reproduced with synthetic inputs | Current behavior |
| --- | --- |
| Configuring a single subdomain widened the scope to its parent. Similar-looking resource hosts and off-site inline references entered the queue. | The configured DNS name and its descendants define the boundary. The CLI filters provider results and checks resource destinations before sampling and dispatch. Internationalized names use the HTTP client's spelling. |
| All three website fetchers disabled certificate checks, followed redirects, and read redirect bodies. | Each verifies HTTPS certificates and skips 3xx responses. A second loopback server received zero redirected requests. |
| All five scan stages passed a private DNS answer to the socket dialer. On a cold start, suffix parsing also attempted a separate HTTP request. | The shared connector checks the numeric addresses used for each new connection and rejects the entire answer if any address is excluded. The CLI uses the bundled suffix list. |
| Raw values and credential-bearing URLs appeared in worker results, terminal output, CSV cells or error messages. | Workers return categories and origins. The CLI reports counts and records exception types for failed website stages. New CSVs omit userinfo, paths, queries, fragments and values, including when the writer receives older result tuples. |
| All six discovery provider handlers printed the full URL and message from a synthetic HTTP exception. The CLI also printed configured hostnames during successful discovery. | Provider errors report the stage, exception type and available HTTP status. The CLI prints counts for configured domains and in-scope discovery results. |
| Two matches in one resource produced one oversized CSV row and counted as one candidate. A documentation fixture with a public-key label also triggered the matcher. | Each occurrence gets one four-column row. Match and affected-resource counts are separate. All categories are unverified, with a contextual note for labels that can identify public material. |
| One synthetic value matched a field name and a format rule, producing two findings. The same value at two positions produced four. | Exact value spans are grouped within each response. The two fixtures now produce one and two redacted rows respectively, each naming both rules. Partial overlaps and different positions remain separate. |
| Both combinations of mismatched opening and closing quotes produced assignment findings. A plain `app_log_level = "CRITICAL"` also produced a finding. | A quoted assignment must close with its opening delimiter. The generic keyword list no longer treats the log-level setting as evidence. A documentation example labeled `public_key` still illustrates why a match needs review. |

New reports have a separate filename. Historical exports may still contain plaintext. Origin-only reporting means different paths on one host can look identical. The address check excludes internal-only sites, mixed public/private answers and IPv6 transition ranges. OS routing still determines where packets go. Explicit HTTP URLs use an unencrypted connection.

## Research

OWASP identifies tokens, passwords and encryption keys as sensitive logging data. Yelp's design separates detection from the baseline used for auditing. This project omits matched values from its reports entirely. [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude) · [Yelp detect-secrets design](https://github.com/Yelp/detect-secrets/blob/master/docs/design.md)

Yelp treats detections from different plugins as distinct evidence. Here, a row represents one position in the response, so it retains both category names. GitHub tests custom patterns on examples and offers a dry run before they generate alerts. Samsung's CredData uses manually reviewed labels to evaluate detectors. The synthetic cases above measure these specific defects. Overall precision and recall on deployed websites have not been measured. [GitHub custom-pattern testing](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/customize-leak-detection/define-custom-patterns) · [CredData methodology](https://github.com/Samsung/CredData#ground-rules-for-labeling-suspected-credential-information) · [Yelp finding identity](https://github.com/Yelp/detect-secrets/blob/master/docs/design.md#potentialsecret)

Stripe documents public client-side keys and confidential server-side keys. The report preserves an occurrence for owner review and describes the uncertainty. [Stripe key types](https://docs.stripe.com/keys)

The connector uses aiohttp's internal `_resolve_host` hook because it covers DNS results, cache hits and IP literals. It was written for aiohttp 3.11.10 and checked again for 3.14.5, the pinned version since December 2026. When updating aiohttp, run the transport tests against the new version. [Pinned connector source](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/connector.py#L1106-L1210)

In the pinned aiohttp release, formatting a `ClientResponseError` includes both the server message and the request URL. Discovery diagnostics select individual fields from the exception. [Pinned exception source](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/client_exceptions.py#L109-L117)

## Verification

The CLI regression intercepted four provider requests before removal and exactly two afterward, one each to crt.sh and RapidDNS. Both adapters classify each query. The CLI flags a partial report with exit code 1 and keeps the other source's results. Offline fixtures cover recognized empty payloads, timeouts, DNS and HTTP errors, unexpected formats, cancellation and results outside the queried domain. A connector-level test distinguishes a blocked private address from a DNS lookup failure before opening a socket.

The matcher regressions first reproduced mixed-quote assignments, log-level false positives and duplicate findings. The CLI integration test runs the real matcher against a synthetic response and checks the terminal count, CSV rows, combined categories and redaction.

After removing the two providers, 56 tests passed on Windows and the POSIX-only fork test skipped. On Linux x86_64 (kernel `6.12.115-0-virt`, Python 3.12.16), all 57 passed in 7.354 seconds. The Linux VM had only loopback, and both test runners recorded zero external network attempts. The fork regression passed and the separate SIGTERM probe observed exit code `-15`. The earlier benchmark runs on both platforms produced identical error locations.
