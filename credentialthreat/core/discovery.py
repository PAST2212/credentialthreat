"""Outcomes of individual discovery queries; only counts and fixed diagnostics are logged."""

import asyncio
from collections import Counter
from collections.abc import Awaitable, Iterable
from dataclasses import dataclass, field
from json import JSONDecodeError
import logging
import socket

import aiohttp

from credentialthreat.core.diagnostics import log_discovery_error
from credentialthreat.core.website import DestinationBlocked


@dataclass(frozen=True)
class QueryResult:
    provider: str
    domain: str = field(repr=False)
    records: int | None
    values: frozenset[str] = field(default_factory=frozenset, repr=False)
    reason: str | None = None
    available: int | None = None  # records the provider states it holds; above `records`, the answer is partial
    kind: str = "hosts"  # what `values` holds: host names, or page URLs ("urls") for the page stage
    optional: bool = False  # from a provider whose failures are warnings, not failed queries

    @property
    def partial(self) -> bool:
        """The provider states more records than it returned (for example without an account)."""
        return self.available is not None and self.records is not None and self.available > self.records

    @property
    def state(self) -> str:
        if self.reason is not None:
            return "error"
        if self.values:
            return "hits"
        return "empty" if self.records == 0 else "filtered"


class UnexpectedFormat(ValueError):
    pass


class HttpStatusError(Exception):
    def __init__(self, status: int):
        self.status = status


def require_ok(status: int) -> None:
    if status != 200:
        raise HttpStatusError(status)


def error_reason(provider: str, exc: Exception) -> str:
    if isinstance(exc, HttpStatusError):
        logging.warning("%s returned HTTP %d", provider, exc.status)
        return f"HTTP {exc.status}"
    if isinstance(exc, aiohttp.ClientConnectorDNSError) and isinstance(exc.os_error, DestinationBlocked):
        log_discovery_error(provider, exc.os_error)
        return "destination blocked"
    log_discovery_error(provider, exc)
    if isinstance(exc, (aiohttp.ClientConnectorDNSError, socket.gaierror)):
        return "DNS"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, (UnexpectedFormat, JSONDecodeError, UnicodeError, aiohttp.ContentTypeError)):
        return "unexpected format"
    if isinstance(exc, aiohttp.ClientResponseError) and exc.status:
        return f"HTTP {exc.status}"
    return type(exc).__name__


async def observe(provider: str, domain: str, query: Awaitable[tuple], kind: str = "hosts",
                  optional: bool = False) -> QueryResult:
    """Run one provider query: (records, values) or (records, values, records the provider states it holds)."""
    try:
        records, values, *available = await query
        return QueryResult(provider, domain, records, frozenset(values), available=available[0] if available else None,
                           kind=kind, optional=optional)
    except Exception as exc:
        return QueryResult(provider, domain, None, reason=error_reason(provider, exc), kind=kind, optional=optional)


def combined_values(results: Iterable[QueryResult]) -> set[str]:
    return {value for result in results for value in result.values}


class SubdomainProvider:
    name: str
    retry_pause: float = 15.0  # seconds before repeating a query that failed with a server error
    query_interval: float = 12.0  # seconds between two domains' queries, from the provider's published rate
    kind: str = "hosts"  # "urls" for a provider whose values are page URLs
    optional: bool = False  # True for a provider that fails too often for its errors to fail the scan

    def __init__(self):
        self.results: set[str] = set()

    async def _scrape_subdomains(self, session, domain) -> tuple[int, set[str]]:
        raise NotImplementedError

    async def _query(self, session, domain) -> QueryResult:
        result = await observe(self.name, domain, self._scrape_subdomains(session, domain), self.kind, self.optional)
        if result.reason is not None and result.reason.startswith("HTTP 5"):
            await asyncio.sleep(self.retry_pause)
            result = await observe(self.name, domain, self._scrape_subdomains(session, domain), self.kind, self.optional)
        return result

    async def get_report(self, domains, session) -> list[QueryResult]:
        # Domains are queried one after another; the pause keeps several domains within the published rate.
        report = []
        for index, domain in enumerate(domains):
            if index:
                await asyncio.sleep(self.query_interval)
            report.append(await self._query(session, domain))
        return report

    async def get_results(self, domains, session) -> set[str]:
        self.results.update(combined_values(await self.get_report(domains, session)))
        return self.results


def _reason_counts(reasons: Counter) -> str:
    return ", ".join(f"{reason}={n}" for reason, n in sorted(reasons.items()))


def discovery_notes(results: list[QueryResult]) -> list[str]:
    """What to repeat after the report about a discovery that did not fail but is incomplete.

    Names only providers and fixed reasons, never a domain: a partial answer, and each optional provider that failed.
    """
    notes = ["a provider returned only part of its records"] if any(result.partial for result in results) else []
    failed = {}
    for result in results:
        if result.optional and result.reason is not None:
            failed.setdefault(result.provider, Counter())[result.reason] += 1
    notes.extend(f"optional provider {provider} failed ({_reason_counts(reasons)})" for provider, reasons in failed.items())
    return notes


def log_query_summary(results: list[QueryResult]) -> bool:
    """Log per-provider query counts and return whether any query failed.

    A partial answer (the provider states more records than it returned) is a warning, not a failure:
    it is how some providers answer without an account, so it would otherwise fail every large scan.
    So is an error of an optional provider, one that fails for most domains.
    """
    counts = {}
    reasons = {}
    partial = {}
    optional = set()
    failed = False
    for result in results:
        counts.setdefault(result.provider, Counter())[result.state] += 1
        if result.optional:
            optional.add(result.provider)
        if result.reason is not None:
            reasons.setdefault(result.provider, Counter())[result.reason] += 1
            failed = failed or not result.optional
        if result.partial:
            queries, returned, stated = partial.get(result.provider, (0, 0, 0))
            partial[result.provider] = (queries + 1, returned + result.records, stated + result.available)
    for provider, count in counts.items():
        detail = _reason_counts(reasons.get(provider, Counter()))
        part = partial.get(provider)
        logging.log(logging.WARNING if count["error"] or part else logging.INFO,
                    "%s: hits=%d empty=%d filtered=%d errors=%d%s%s%s", provider,
                    count["hits"], count["empty"], count["filtered"], count["error"],
                    f" ({detail})" if detail else "",
                    f", partial={part[0]} ({part[1]} of {part[2]} records)" if part else "",
                    "; optional provider, not counted as a failed query" if count["error"] and provider in optional
                    else "")
    return failed
