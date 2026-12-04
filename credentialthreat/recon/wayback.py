#!/usr/bin/env python3

import asyncio
from itertools import zip_longest
import json
import re
from urllib.parse import urlsplit

import aiohttp
from credentialthreat.core.discovery import HttpStatusError, SubdomainProvider, UnexpectedFormat, error_reason, require_ok
from credentialthreat.core.fetch import BINARY_CONTENT
from credentialthreat.core.website import canonical_url, is_binary_url, url_in_scope

CDX = "https://web.archive.org/cdx/search/cdx"
FIELDS = ["original", "mimetype"]
# A page took 10 to 42 s, and the server ends a query itself with HTTP 504 after 60 s.
QUERY_TIMEOUT = aiohttp.ClientTimeout(total=75, connect=10)

UUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
# Kasada loads its challenge scripts under a fresh pair of ids per visit, such as /<id>/<id>/ips.js; they were 73%
# of a large retailer's archived script URLs.
CHALLENGE_PATH = re.compile(f"/{UUID}/{UUID}/", re.IGNORECASE)
SCRIPT_TYPE = re.compile(r"(?:application|text)/(?:x-)?(?:java|ecma)script")
DATA_TYPE = re.compile(r"(?:application|text)/(?:(?:[\w.-]+\+)?json|(?:x-)?yaml|xml)|text/plain")
SCRIPT_EXTENSIONS = frozenset(("js", "mjs", "cjs"))
DATA_EXTENSIONS = frozenset(("json", "map", "xml", "txt", "env", "yml", "yaml", "ini", "conf", "config", "cfg",
                             "properties", "toml"))


def _spread(total: int, count: int) -> list[int]:
    """`count` page numbers spread evenly over `total` pages, or all of them. Each is the middle of its share,
    because the first and last page of a domain share their index block with other domains."""
    if total <= count:
        return list(range(total))
    return [(2 * share + 1) * total // (2 * count) for share in range(count)]


def _transient(exc: Exception) -> bool:
    return isinstance(exc, TimeoutError) or isinstance(exc, HttpStatusError) and exc.status >= 500


def _is_file(url: str, mimetype: str) -> bool:
    """A script or a data or configuration file, by its archived type or else by its extension."""
    if SCRIPT_TYPE.fullmatch(mimetype) or DATA_TYPE.fullmatch(mimetype):
        return True
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return extension in SCRIPT_EXTENSIONS or extension in DATA_EXTENSIONS


def _select(pages: list[list[tuple[str, str]]], domain: str, max_page_urls: int) -> set[str]:
    """Every script and data file, and at most `max_page_urls` other pages, taking turns between the index pages."""
    files, documents, seen = set(), [], set()
    for rows in pages:
        kept = []
        for original, mimetype in rows:
            url = canonical_url(original)
            mimetype = mimetype.split(";", 1)[0].strip().lower()
            if (not url or not url_in_scope(url, [domain]) or is_binary_url(url) or BINARY_CONTENT.match(mimetype)
                    or CHALLENGE_PATH.match(urlsplit(url).path)):
                continue
            # One URL per path: the index lists a path before its queries, so the plain path is kept.
            path = url.split("://", 1)[1].split("?", 1)[0]
            if path in seen:
                continue
            seen.add(path)
            if _is_file(url, mimetype):
                files.add(url)
            else:
                kept.append(url)
        documents.append(kept)
    turns = [url for turn in zip_longest(*documents) for url in turn if url is not None]
    return files | set(turns[:max_page_urls])


class ScanerWaybackUrls(SubdomainProvider):
    """URLs that the Wayback Machine archived under a domain. They go to the page stage, like the OTX URLs.

    The archive knew more than 200,000 URLs of a large retailer, where OTX knew 264, and 17 of 40 archived scripts
    still answered. The CDX index lists them in pages of one index block each, sorted by host and path, and a large
    domain has thousands of such pages. So only a few pages, spread over the index, are read. Scripts and data or
    configuration files are kept first: most pages sat behind bot protection, while the scripts were not challenged.
    The service failed often: a page that fails with a server error or a timeout is skipped, and a second failure,
    or any other error, ends the reading. The summary reports a partial answer with an estimated total.
    """
    name = "Wayback Machine"
    kind = "urls"
    # The wayback client names an enforced limit of 30 requests per minute and keeps to 24, as the Internet Archive
    # asked it to.
    page_pause = 2.5
    query_interval = 2.5
    retry_pause = 10.0
    max_pages = 4
    max_failures = 2
    max_page_urls = 1000

    @classmethod
    async def _scrape_subdomains(cls, session: aiohttp.ClientSession, domain: str) -> tuple[int, set[str], int | None]:
        total = await cls._page_count(session, domain)
        records, pages, failures = 0, [], []
        for page in _spread(total, cls.max_pages):
            await asyncio.sleep(cls.page_pause)
            try:
                rows = await cls._page(session, domain, page)
            except Exception as exc:
                failures.append(exc)
                if not _transient(exc) or len(failures) >= cls.max_failures:
                    break
                continue
            records += len(rows)
            pages.append(rows)
        if failures and not pages:
            raise failures[-1]
        for exc in failures:  # skipped pages, logged by status and exception type only
            error_reason(cls.name, exc)
        available = round(records * total / len(pages)) if len(pages) < total else None
        return records, _select(pages, domain, cls.max_page_urls), available

    @staticmethod
    async def _page_count(session: aiohttp.ClientSession, domain: str) -> int:
        params = {"url": domain, "matchType": "domain", "showNumPages": "true"}
        async with session.get(CDX, params=params, timeout=QUERY_TIMEOUT) as response:
            require_ok(response.status)
            text = (await response.text()).strip()
        if not text.isdigit():
            raise UnexpectedFormat
        return int(text)

    @staticmethod
    async def _page(session: aiohttp.ClientSession, domain: str, page: int) -> list[tuple[str, str]]:
        params = {"url": domain, "matchType": "domain", "fl": ",".join(FIELDS), "collapse": "urlkey", "output": "json",
                  "page": page}
        async with session.get(CDX, params=params, timeout=QUERY_TIMEOUT) as response:
            require_ok(response.status)
            data = json.loads(await response.text())
        # Captures come after a header row that names the fields; a page without captures is an empty list.
        if not isinstance(data, list) or data and data[0] != FIELDS:
            raise UnexpectedFormat
        rows = []
        for row in data[1:]:
            if not isinstance(row, list) or len(row) != len(FIELDS) or not all(isinstance(field, str) for field in row):
                raise UnexpectedFormat
            rows.append((row[0], row[1]))
        return rows
