"""HTTP request helpers shared by the website scan stages."""

import asyncio
import codecs
from collections import Counter
import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import email.utils
import logging
import random
import re
import time
from urllib.parse import urlsplit

import aiohttp
from yarl import URL

from credentialthreat.core import findings
from credentialthreat.core.website import DestinationBlocked, canonical_url, join_url, url_in_scope


logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 10 * 2**20
MAX_REDIRECTS = 3
MAX_ATTEMPTS = 3
RETRY_STATUSES = frozenset({429, 503})
MAX_RETRY_DELAY = 30.0
CHUNK_BYTES = 64 * 1024
# SVG is XML text and can carry script, so it stays readable.
BINARY_CONTENT = re.compile(
    r"(image/(?!svg)|audio/|video/(?!mp2t)|font/|application/(pdf|zip|gzip|x-gzip|x-tar|x-rar|x-7z"
    r"|vnd\.ms-|msword|vnd\.openxmlformats|wasm))", re.IGNORECASE)
# Types that say nothing about the body: nginx sends application/octet-stream for every extension it has no type
# for (.env, .yml, .map, .bak) and video/mp2t for TypeScript sources (.ts). The first chunk decides: binary data
# holds NUL bytes, text does not, unless it is UTF-16.
GENERIC_CONTENT = re.compile(r"(application/octet-stream|video/mp2t)\b", re.IGNORECASE)
# How a file says that it is UTF-16: its first two bytes (PowerShell writes them) or the Content-Type header.
UTF16_MARKS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
UTF16_CHARSET = re.compile(r"""(?<![\w-])charset=["']?utf-16(le|be)?(?![\w-])""", re.IGNORECASE)


# aiohttp rejects a header line over 8,190 bytes by default. A production page sent an 8,249-byte
# Content-Security-Policy, so the page, its links and its resources were lost.
MAX_HEADER_BYTES = 64 * 1024


def website_session(connector: aiohttp.BaseConnector, timeout: aiohttp.ClientTimeout) -> aiohttp.ClientSession:
    """The HTTP session of a website stage, which accepts header lines up to MAX_HEADER_BYTES and keeps no cookies.

    Cookies for a whole domain added up over the hosts a worker visited, until other hosts refused the long header.
    """
    return aiohttp.ClientSession(connector=connector, timeout=timeout, cookie_jar=aiohttp.DummyCookieJar(),
                                 max_line_size=MAX_HEADER_BYTES, max_field_size=MAX_HEADER_BYTES)


# A host is given up when this many requests in a row got no answer, over at least this time. The time keeps a host
# that restarts or is unreachable for a moment. Requests count, not URLs: a retry queues behind the other URLs in
# flight, so with pauses of 30 seconds it took 50 minutes until ten URLs had used up their attempts.
GIVE_UP_FAILURES = 10
GIVE_UP_SECONDS = 120.0


class HostGivenUp(Exception):
    """The host answered none of its recent requests, so it gets no further ones."""


class HostPacer:
    """Per-host request pacing inside one worker process (additive increase, multiplicative decrease).

    Each host starts at ``rate`` requests per second. A 429/503 pauses every request to that host
    for the announced delay and halves its rate (not below ``floor``). Each other response raises
    the rate by a small step, never above the start. Several workers that back off independently
    therefore settle below a server's limit instead of multiplying the load on it.
    """

    def __init__(self, rate: float = 25.0, floor: float = 0.5, clock=time.monotonic, sleep=None,
                 connections: int | None = None):
        self.start = rate
        self.floor = floor
        self.clock = clock
        self.sleep = sleep
        self.connections = connections  # requests per host at once; None means unlimited
        self.rates: dict[str, float] = {}
        self.next_slot: dict[str, float] = {}
        self.paused_until: dict[str, float] = {}
        self.failures: dict[str, tuple[int, float]] = {}  # requests without an answer in a row, and since when
        self.given_up: set[str] = set()
        self._in_flight: dict[str, asyncio.Semaphore] = {}

    @contextlib.asynccontextmanager
    async def slot(self, host: str):
        """Hold one of the host's request slots, then wait for its next pacing slot.

        Waiting here, outside the HTTP client, keeps queued requests from using up their
        timeout, which aiohttp also counts while a request waits for a pooled connection.
        """
        if not self.connections:
            await self.wait(host)
            yield
            return
        semaphore = self._in_flight.setdefault(host, asyncio.Semaphore(self.connections))
        async with semaphore:
            await self.wait(host)
            yield

    async def wait(self, host: str) -> None:
        sleep = self.sleep or asyncio.sleep
        while True:
            if host in self.given_up:
                raise HostGivenUp
            now = self.clock()
            slot = max(now, self.next_slot.get(host, now), self.paused_until.get(host, now))
            if slot <= now:
                self.next_slot[host] = now + 1.0 / self.rates.get(host, self.start)
                return
            await sleep(slot - now)

    def throttled(self, host: str, delay: float) -> None:
        self.rates[host] = max(self.floor, self.rates.get(host, self.start) / 2)
        self.paused_until[host] = max(self.paused_until.get(host, 0.0), self.clock() + delay)

    def failed(self, host: str) -> None:
        """Count a request that cost time and got no answer: HTTP 429 or 503, a timeout or a connection dropped
        before any of the body arrived."""
        count, since = self.failures.get(host, (0, self.clock()))
        self.failures[host] = (count + 1, since)
        if count + 1 >= GIVE_UP_FAILURES and self.clock() - since >= GIVE_UP_SECONDS:
            self.given_up.add(host)

    def succeeded(self, host: str) -> None:
        self.failures.pop(host, None)
        rate = self.rates.get(host, self.start)
        if rate < self.start:
            self.rates[host] = min(self.start, rate + self.start / 32)


ANUBIS_TEST_COOKIE = re.compile(r"^\s*[^=;]*-anubis-cookie-verification=", re.IGNORECASE)


def is_bot_challenge(status: int, headers) -> bool:
    """True for a response that a bot-management service marks as a challenge instead of content.

    Kasada sends its challenge with an ``x-kpsdk-ct`` token, Cloudflare with ``cf-mitigated: challenge``, both with an
    error status. A challenge page only loads the service's script, which is fetched anew under a unique URL every time.
    Anubis answers with HTTP 200 and sets a ``<prefix>-anubis-cookie-verification`` cookie to test cookie support.
    """
    cookies = headers.getall("Set-Cookie", ()) if hasattr(headers, "getall") else ()
    if any(ANUBIS_TEST_COOKIE.match(cookie) for cookie in cookies):
        return True
    if 200 <= status < 300:
        return False
    return "x-kpsdk-ct" in headers or (headers.get("cf-mitigated") or "").strip().lower() == "challenge"


def connection_failure(exc: Exception) -> str:
    """Outcome name for a request that never got a response, by cause (no exception text)."""
    if isinstance(exc, aiohttp.ClientConnectorDNSError):
        return "destination blocked" if isinstance(exc.os_error, DestinationBlocked) else "DNS"
    if isinstance(exc, aiohttp.ClientSSLError):  # includes certificate errors
        return "TLS"
    return "connection"


@dataclass(frozen=True)
class Page:
    url: str  # final URL after in-scope redirects
    status: int
    text: str
    content_type: str = ""


def retry_delay(headers, attempt: int) -> float:
    """Seconds announced by Retry-After (seconds or HTTP date), else exponential backoff; capped."""
    value = (headers.get("Retry-After") or "").strip()
    delay = None
    if value.isascii() and value.isdigit():
        delay = float(value)
    elif value:
        try:
            delay = (email.utils.parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()
        except (TypeError, ValueError):
            delay = None
    if delay is None or delay < 0:
        delay = 2.0 ** attempt
    return min(delay, MAX_RETRY_DELAY)


def _redirect_target(url: str, location: str | None, scope) -> str | None:
    if not location or not scope:
        return None
    target = canonical_url(join_url(url, location))
    return target if target and url_in_scope(target, scope) else None


def _decode(body: bytes, content_type: str) -> str:
    """The body as UTF-16 or UTF-8 text, without the bytes that cannot be decoded."""
    if body.startswith(UTF16_MARKS):
        return body.decode("utf-16", "ignore")  # the mark gives the byte order and is left out
    charset = UTF16_CHARSET.search(content_type)
    # A server may announce UTF-16 for text that is UTF-8. Such text holds no NUL byte, UTF-16 has one per ASCII letter.
    if charset and b"\0" in body:
        return body.decode("utf-16-be" if (charset[1] or "").lower() == "be" else "utf-16-le", "ignore")
    return body.decode("utf-8", "ignore")


@dataclass
class _Body:
    """The body of one response as received. It stays undecoded until it is returned: text can take four times the
    memory, and a request that keeps a part may wait long for its next attempt."""
    url: str
    status: int
    content_type: str
    data: bytearray = field(default_factory=bytearray)
    truncated: bool = False  # longer than the size limit
    error: Exception | None = None  # what ended the body before its announced length

    @property
    def success(self) -> bool:
        return 200 <= self.status < 300

    @property
    def outcome(self) -> str:
        if not self.success:
            return f"HTTP {self.status} read"  # never ok
        return "truncated" if self.truncated or self.error is not None else "ok"

    def page(self) -> Page:
        return Page(self.url, self.status, _decode(self.data, self.content_type), self.content_type.lower())


async def _read_body(response, url: str, max_bytes: int, content_type: str) -> _Body | None:
    """The body of a response, or None when a generic type turns out to be binary.

    When reading fails, the body holds what came before, and ``error``. Without a single byte the error is raised.
    """
    body = _Body(url, response.status, content_type)
    sniff = GENERIC_CONTENT.match(content_type) and not UTF16_CHARSET.search(content_type)
    try:
        async for chunk in response.content.iter_chunked(CHUNK_BYTES):
            if sniff and not body.data and b"\0" in chunk and not chunk.startswith(UTF16_MARKS):
                return None
            body.data += chunk
            if len(body.data) > max_bytes:
                del body.data[max_bytes:]
                body.truncated = True
                break
    except (asyncio.TimeoutError, aiohttp.ClientError) as exc:
        if not body.data:
            raise
        body.error = exc
    return body


def _drop_tracebacks(exc: BaseException | None) -> None:
    """Remove the traceback of an error and of each error behind it.

    The part and aiohttp keep errors. Each traceback leads to the variables of the request and of its caller, such as
    the page text, so all of them would stay in memory until the next garbage collection.
    """
    seen = set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        exc.__traceback__ = None
        exc = exc.__cause__ or exc.__context__


def _longer(part: _Body | None, body: _Body) -> _Body:
    """The longer of two parts. The other one is emptied, because a waiting request may still refer to it."""
    if part is None:
        return body
    longer, shorter = (body, part) if len(body.data) > len(part.data) else (part, body)
    shorter.data.clear()
    return longer


async def fetch_text(session, url: str, headers: dict, *, scope=(), limiter=None, pacer: HostPacer | None = None,
                     outcomes: Counter | None = None, sleep=None, max_bytes: int = MAX_BODY_BYTES,
                     connect_retries: int = 0) -> Page | None:
    """GET a text resource without automatic redirects.

    Redirects are followed only to URLs inside ``scope`` (at most MAX_REDIRECTS hops); every hop
    goes through the same connector checks. 429/503 and read timeouts are retried, connect timeouts
    up to ``connect_retries`` times. A host that stays without an answer is given up (``HostPacer.failed``). Bot
    challenges and binary content types are not downloaded, a generic type is read unless its first chunk holds a NUL
    byte and is not UTF-16, and bodies are cut at ``max_bytes``. When a body ends early and no later attempt reads it
    to the end, the longest part that was received is returned and counted as ``truncated``. A 2xx part also wins over
    a complete error page. Error-status bodies are returned for scanning but counted as ``HTTP <status> read``, not
    ``ok`` or ``truncated``. A URL that another request of the scan has requested, in any worker, is not requested
    again and counts as ``already requested``. Each call adds exactly one entry to ``outcomes``.
    """
    outcomes = outcomes if outcomes is not None else Counter()
    sleep = sleep or asyncio.sleep
    connect_timeouts = 0
    cookies = None  # set by this request's redirects, for sites that redirect until their cookie comes back
    part = None  # the longest body received from this URL before the connection ended
    requested = set()  # URLs of this call; a redirect back to one of them goes on, as a cookie check needs

    def incomplete(reason: str, answer: Page | None = None) -> Page | None:
        """End with the part if it holds text, else with the answer, counted as the reason."""
        page = None
        if part is not None:
            outcome, page = part.outcome, part.page()  # the outcome first: it depends on the error
            part.data.clear()
            part.error = None
        if page is None or not page.text:
            outcomes[reason] += 1
            return answer
        outcomes[outcome] += 1
        return page

    for _hop in range(MAX_REDIRECTS + 1):
        key = canonical_url(url) or url
        if key not in requested:
            # Two URLs that redirect to one page would read it twice and report each finding in it twice.
            if not findings.first_request(key):
                return incomplete("already requested")
            requested.add(key)
        attempt = 0
        while True:
            attempt += 1
            wait = None
            answered = False  # whether this attempt counts as an answer of the host
            host = urlsplit(url).hostname or ""
            try:
                # The host slot is held only for this attempt; retries wait for it again.
                async with pacer.slot(host) if pacer is not None else contextlib.nullcontext():
                    if limiter is not None:
                        async with limiter:
                            pass
                    async with session.get(url, headers=headers, allow_redirects=False,
                                           cookies=cookies.filter_cookies(URL(url)) if cookies else None) as response:
                        status = response.status
                        if is_bot_challenge(status, response.headers):
                            # The challenge holds no site content, and repeating the request does not pass it.
                            return incomplete("bot challenge")
                        if status in RETRY_STATUSES:
                            delay = retry_delay(response.headers, attempt)
                            if pacer is not None:
                                pacer.throttled(host, delay)  # the next attempt waits in pacer.wait
                                pacer.failed(host)
                            if attempt >= MAX_ATTEMPTS:
                                return incomplete(f"HTTP {status}")
                            wait = 0.0 if pacer is not None else delay
                        else:
                            content_type = (response.headers.get("Content-Type") or "").strip()
                            redirect, binary = 300 <= status < 400, bool(BINARY_CONTENT.match(content_type))
                            body = (None if redirect or binary
                                    else await _read_body(response, url, max_bytes, content_type))
                            error = body.error if body is not None else None
                            # A host whose files are all shorter than announced answers, one that stalls does not.
                            answered = not isinstance(error, asyncio.TimeoutError)
                            if answered and pacer is not None:
                                pacer.succeeded(host)
                            if error is not None:
                                part = _longer(part, body)
                                raise error
                            if redirect:
                                target = _redirect_target(url, response.headers.get("Location"), scope)
                                if target is None:
                                    return incomplete("redirect skipped")
                                if set_cookies := response.headers.getall("Set-Cookie", ()):
                                    cookies = cookies or aiohttp.CookieJar()
                                    cookies.update_cookies_from_headers(set_cookies, URL(url))
                                if target != url and part is not None:
                                    part.data.clear()
                                    part = None
                                url = target
                                break
                            if body is None:
                                return incomplete("binary")
                            if part is not None and part.success and not body.success:
                                # Typically a server dies in the middle of a file and a proxy answers the retry.
                                return incomplete(body.outcome, body.page())
                            outcomes[body.outcome] += 1
                            return body.page()
            except HostGivenUp:
                return incomplete("host given up")
            except aiohttp.ConnectionTimeoutError as exc:
                # A host that did not accept a connection rarely does on a second try. But when CPU-bound
                # work blocks the event loop past sock_connect, a connection that succeeded ends the same way.
                _drop_tracebacks(exc)
                connect_timeouts += 1
                if pacer is not None:
                    pacer.failed(host)
                if connect_timeouts > connect_retries:
                    return incomplete("connect timeout")
                attempt -= 1  # the retry does not use up the attempts for 429/503 and read timeouts
            except (asyncio.TimeoutError, aiohttp.ServerDisconnectedError, aiohttp.ClientPayloadError) as exc:
                _drop_tracebacks(exc)
                if pacer is not None and not answered:
                    pacer.failed(host)
                if attempt >= MAX_ATTEMPTS:
                    return incomplete("timeout" if isinstance(exc, asyncio.TimeoutError) else "connection")
                wait = 2.0 ** attempt
            except (aiohttp.ClientConnectionError, aiohttp.InvalidURL) as exc:
                _drop_tracebacks(exc)
                return incomplete(connection_failure(exc))
            except aiohttp.ClientResponseError as exc:
                # The answer could not be parsed as HTTP, for example binary data from a push or VPN endpoint on 443.
                _drop_tracebacks(exc)
                return incomplete("invalid response")
            except Exception as exc:
                logger.error("Website request failed (%s)", type(exc).__name__)
                return incomplete("error")
            if wait:
                await sleep(wait)
    return incomplete("too many redirects")


def get_header() -> dict:
    user_agents = [
        'Mozilla/5.0 (Linux; Android 10; LM-Q730) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/107.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/81.0.4044.138 Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.84 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 11; SM-A115F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/85.0.4183.121 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 12; M2101K7AG) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 9; INE-LX2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.150 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/86.0.4240.111 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; CPH2179) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (Linux; Android 12; motorola edge 5G UW (2021)) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 9; SM-J530F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.82 Safari/537.36',
        'Mozilla/5.0 (Android 10; Mobile; rv:109.0) Gecko/113.0 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/94.0.4606.54 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.106 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/83.0.4103.106 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; CPH1819) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.131 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 11; A509DL) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 11; SM-A207M) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 12; SM-M515F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/101.0.4951.41 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3770.80 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/99.0.4844.82 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; HRY-LX1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Linux; Android 11; moto g pure) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (Linux; Android 10; CPH1931) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/74.0.3729.108 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/83.0.4103.116 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/81.0.4044.122 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; Infinix X656) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.13; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4147.89 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 11; SM-A207F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.150 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; JSN-L21) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 12; SM-S127DL) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/84.0.4147.125 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/79.0.3945.117 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.3; Win64; x64; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Linux; Android 12; SM-A135U) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/68.0.3440.25 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.2; Win64; x64; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Linux; Android 12; FNE-NX9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Android 11; Mobile; rv:109.0) Gecko/113.0 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.100 Safari/537.36',
        'Mozilla/5.0 (Android 12; Mobile; rv:109.0) Gecko/113.0 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/89.0.4389.72 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.3; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36 Edg/113.0.1774.35',
        'Mozilla/5.0 (Linux; Android 10; SM-N960F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; Lenovo TB-8505F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 12; SM-A115F) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; M2004J19C) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 13; SM-A536E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.4430.93 Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; ELE-L29) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Linux; Android 10; COL-L29) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Mobile Safari/537.36',
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36',
        'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/72.0.3626.121 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.3; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Android 13; Mobile; rv:109.0) Gecko/113.0 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/73.0.3683.103 Safari/537.36',
        'Mozilla/5.0 (Windows NT 6.1; rv:109.0) Gecko/20100101 Firefox/113.0',
        'Mozilla/5.0 (Windows NT 6.1; Win64; x64; rv:109.0) Gecko/20100101 Firefox/113.0'
    ]

    headers = {
        'Cache-Control': 'no-cache',
        'Pragma': 'no-cache',
        'Accept-Encoding': 'gzip, deflate',
        'User-Agent': random.choice(user_agents)
    }

    return headers
