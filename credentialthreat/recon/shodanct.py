#!/usr/bin/env python3

import json

import aiohttp
from credentialthreat.core.discovery import SubdomainProvider, UnexpectedFormat, require_ok
from credentialthreat.core.website import host_in_scope

HOSTNAMES = "https://ctl.shodan.io/api/v1/domain/{domain}/hostnames"
# Shodan CT answered after 30.3 s, past the 30 s of the discovery session. It ends a query itself after about 30 s,
# with HTTP 504 or an empty answer.
QUERY_TIMEOUT = aiohttp.ClientTimeout(total=60, connect=10)


class ScanerShodanCt(SubdomainProvider):
    """Host names from Shodan's mirror of the public Certificate Transparency logs, without an API key.

    For a large retailer it returned 2,299 names where crt.sh returned 1,100, and only 179 names were in both.
    For a domain with many certificates it can answer HTTP 200 with an empty body, which its CDN keeps for five days;
    that is no confirmed zero, so it counts as an unrecognized answer. On one day it answered 7 of 9 domains that way or
    with HTTP 504, so its errors are warnings that do not fail the scan.
    """
    name = "Shodan CT"
    optional = True
    retry_pause = 5.0  # Shodan publishes 1 request per second for its API plans, none for the CT log API
    query_interval = 1.0

    @staticmethod
    async def _scrape_subdomains(session: aiohttp.ClientSession, domain: str) -> tuple[int, set[str]]:
        async with session.get(HOSTNAMES.format(domain=domain), timeout=QUERY_TIMEOUT) as response:
            require_ok(response.status)
            entries = json.loads(await response.text())
        # A domain without names is an empty list.
        if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
            raise UnexpectedFormat
        names = set()
        for entry in entries:
            host = entry.strip().lower().removeprefix("*.")
            if host_in_scope(host, [domain]):
                names.add(host)
        return len(entries), names
