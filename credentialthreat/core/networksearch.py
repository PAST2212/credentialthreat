#!/usr/bin/env python3

import re
import asyncio
from dataclasses import dataclass
import logging
from typing import Union
import tldextract
import json
from collections import Counter
import aiohttp
from aiolimiter import AsyncLimiter
from credentialthreat.core import findings
from credentialthreat.core.credentialsearch import ScanerCredentials, script_imports
from credentialthreat.core.fetch import HostPacer, Page, fetch_text, get_header, website_session
from credentialthreat.core.interrupt_handler import AsyncCancellationManager
from credentialthreat.core.markup import Tag, find_tags
from credentialthreat.core.website import (URL_PADDING, PublicDestinationConnector, canonical_url, module_imports,
                                           report_origin, resolve_reference, url_in_scope)


logger = logging.getLogger(__name__)


def is_translation(link: Tag) -> bool:
    """A <link rel="alternate" hreflang> names the page in another language, with the same scripts and values.

    One help page listed 108 translations of itself; following them made translations 88% of a scan's resources.
    """
    return bool(link.attrs.get("hreflang")) and "alternate" in link.attrs.get("rel", "").lower().split()


@dataclass
class ScrapNetworkUrls:
    origin_url: str
    script_url: str


class ScanerNetworkResources:
    def __init__(self, max_concurrent_requests: int = 25, window_size: int = 50, scope=(),
                 host_connections: int | None = None) -> None:
        self.pages: set[str] = set()  # page URLs requested here, read or not, including redirect targets
        self.matcher = ScanerCredentials()  # only its rules are used; it sends no requests
        self.max_concurrent_requests = max_concurrent_requests
        self.host_connections = host_connections or max_concurrent_requests  # this worker's share
        self.window_size = window_size  # requests in flight per worker process
        self.rate_limiter = AsyncLimiter(max_concurrent_requests, 1)
        self.pacer = HostPacer(rate=max_concurrent_requests, connections=self.host_connections)  # per host: pacing, 429/503 backoff, request slots
        self.cancellation_manager = AsyncCancellationManager()
        self.scope = tuple(scope)
        self.outcomes: Counter = Counter()

    @staticmethod
    def parse(page: Page) -> list[Tag]:
        """The page's tags that can reference a page or a resource."""
        markup = page.text
        # WordPress JSON API responses embed HTML with escaped URLs; re-serializing unescapes them.
        if 'application/json' in page.content_type:
            try:
                markup = f"<html><body>{json.dumps(json.loads(markup))}</body></html>"
            except json.JSONDecodeError:
                pass
        return find_tags(markup, ("a", "script", "link", "iframe", "frame", "embed", "object"))

    async def _get_request(self, url: str, header, session: aiohttp.ClientSession) -> Union[None, Page]:
        """The page as read (final URL, status, text, content type), or None when it could not be read."""
        # Parsing or matching another page can block this worker's loop past sock_connect and turn a connection
        # that succeeded into a connect timeout, so retry once (a dead host costs one more connect timeout).
        return await fetch_text(session, url, header, scope=self.scope, limiter=self.rate_limiter,
                                pacer=self.pacer, outcomes=self.outcomes, connect_retries=1)

    @staticmethod
    def _clean_url(url: str) -> str:
        """The address without escaping backslashes, and without blanks and quotes around it.

        Slashes stay as they are, because a server can tell `//` in a path from `/`.
        """
        try:
            url = url.replace('\\"', '"')

            # A run of backslashes escapes the slash after it. Without a slash after it, the run stands for one slash.
            # One pattern covers both cases: one that requires the slash would try a long run from every position.
            url = re.sub(r'\\++/?+', '/', url)

            # Blanks and quotes together, because a blank can follow a quote
            return url.strip(URL_PADDING + '"\'')
        except Exception as e:
            logger.error("URL normalization failed (%s)", type(e).__name__)
            return url

    def _extract_url(self, element: Tag, attr: str, base_url: str, domains_input: list[str], tld_extract: tldextract.tldextract.TLDExtract) -> list[ScrapNetworkUrls]:
        results = []
        if url := element.attrs.get(attr):
            if full_url := resolve_reference(base_url, self._clean_url(url), domains_input):
                results.append(ScrapNetworkUrls(base_url, full_url))
        return results

    def page_candidates(self, page: Page) -> list[tuple]:
        """The redacted candidates in a fetched page's text."""
        if matches := self.matcher._findings(page.text):
            candidate = (report_origin(page.url), report_origin(page.url), matches)
            findings.save(candidate)
            return [candidate]
        return []

    def page_references(self, url: str, tags: list[Tag], domains_input) -> list[ScrapNetworkUrls]:
        """Resources a fetched page references."""
        results = []
        for tag in tags:
            if tag.name == "a" or (tag.name == "link" and is_translation(tag)):
                continue
            for attr in ('src', 'data-src') if tag.name == "script" else ('href', 'src', 'data', 'data-src'):
                results.extend(self._extract_url(tag, attr, url, domains_input, None))

            if tag.name == "script" and "src" not in tag.attrs and (script_text := tag.text):  # inline script
                # ES module imports, then the script loaders whose argument is a plain URL
                references = module_imports(script_text)
                for pattern in (r'require\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)',
                                r'importScripts\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)',
                                r'loadScript\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)'):
                    references.extend(match.group(1) for match in re.finditer(pattern, script_text))
                for reference in references:
                    if imported_url := resolve_reference(url, reference, domains_input):
                        results.append(ScrapNetworkUrls(url, imported_url))
        return results

    async def _fetch_network_sources(self, url: str, domains_input: list[str], tld_extract: tldextract.tldextract.TLDExtract, header, session: aiohttp.ClientSession) -> tuple[list[ScrapNetworkUrls], list[tuple]]:
        """Resources the page references, and the redacted candidates in the page text itself.

        The page is fetched once here; the credential stage does not request it again.
        """
        results = []
        candidates = []
        try:
            url = canonical_url(self._clean_url(url)) or ""
            if not url_in_scope(url, domains_input):
                return results, candidates
            self.pages.add(url)
            page = await self._get_request(url, header, session)
            if page is not None:
                url = page.url
                self.pages.add(url)
                # The candidates come first: they are kept when a page's markup defeats the rest.
                candidates = self.page_candidates(page)
                results = self.page_references(url, self.parse(page), domains_input)
                # A script in the page list (from a URL source, for example) is not fetched again in the
                # credential stage, so the modules it imports become resources here.
                results.extend(ScrapNetworkUrls(url, module) for module in script_imports(page, domains_input))

        except Exception as exc:
            logger.error("Page processing failed (%s)", type(exc).__name__)

        return results, candidates

    async def process_network_sources(self, network_points: list[str], domains_input: list[str], tld_extract: tldextract.tldextract.TLDExtract) -> tuple[list[ScrapNetworkUrls], list[tuple]]:
        connector = PublicDestinationConnector(
            limit_per_host=self.host_connections,
            force_close=False,
            keepalive_timeout=300,
            enable_cleanup_closed=True,
            ttl_dns_cache=600
        )
        timeout = aiohttp.ClientTimeout(total=45, sock_read=30, sock_connect=5)
        header = get_header()

        all_results = []
        all_candidates = []
        try:
            async with website_session(connector, timeout) as session:
                results = await self.cancellation_manager.run_window(
                    network_points,
                    lambda url: self._fetch_network_sources(url, domains_input, tld_extract, header, session),
                    self.window_size)
                scanned = [found for found in results if isinstance(found, tuple)]
                all_results = [item for resources, _ in scanned for item in resources]
                all_candidates = [candidate for _, candidates in scanned for candidate in candidates]

        except (asyncio.CancelledError, KeyboardInterrupt):
            logger.info("Operation cancelled, cleaning up...")
            await self.cancellation_manager.cancel_all()
        finally:
            await connector.close()

        return all_results, all_candidates

    async def get_results(self, network_points: list[str], domains_input: list[str], tld_extract: tldextract.tldextract.TLDExtract) -> tuple[list[ScrapNetworkUrls], set[str], list[tuple], dict[str, int]]:
        """Resources found on the pages, the page URLs requested, the redacted candidates in the page texts, and the request outcome counts."""
        logging.basicConfig(level=logging.INFO, format='%(message)s')
        results, candidates = await self.process_network_sources(network_points=network_points, domains_input=domains_input, tld_extract=tld_extract)
        return results, self.pages, candidates, dict(self.outcomes)
