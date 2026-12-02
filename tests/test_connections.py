"""Website sessions against a real local server that answers for any number of host names."""

import logging
import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
from aiohttp import web

from credentialthreat.core import website
from credentialthreat.core.credentialsearch import ScanerCredentials
from credentialthreat.core.networksearch import ScanerNetworkResources
from credentialthreat.core.subdomainsearch import SubdomainScanner


class LocalSites(unittest.IsolatedAsyncioTestCase):
    """Resolves every host name to one local server, which records its open connections."""

    async def asyncSetUp(self):
        async def resolve(host, port=0, family=socket.AF_INET):
            return [dict(hostname=host, host="127.0.0.1", port=port, family=socket.AF_INET, proto=0, flags=0)]

        self.enterContext(patch("aiohttp.connector.DefaultResolver",
                                return_value=Mock(resolve=resolve, close=AsyncMock())))
        self.enterContext(patch.object(website, "_public_destination", return_value=True))
        self.peak = 0
        self.clients = set()

        async def page(request):
            self.peak = max(self.peak, len(self.runner.server.connections))
            self.clients.add(request.transport.get_extra_info("peername"))
            return self.answer(request)

        app = web.Application()
        app.router.add_get("/{path:.*}", page)
        self.runner = web.AppRunner(app, access_log=None)
        await self.runner.setup()
        self.addAsyncCleanup(self.runner.cleanup)
        listener = socket.create_server(("127.0.0.1", 0))
        await web.SockSite(self.runner, listener).start()
        self.port = listener.getsockname()[1]

    def answer(self, request):
        return web.Response(text="<p>page</p>", content_type="text/html")

    def url(self, host):
        return f"http://{host}.example.com:{self.port}/"


class IdleConnectionTests(LocalSites):
    async def test_connections_to_finished_hosts_do_not_pile_up(self):
        # Every host of a large scan left one open connection behind for minutes. On Linux, 2,500 hosts used up the
        # usual 1,024 file descriptors and 881 pages were lost; on Windows the workers grew to 4.2 GB.
        urls = [self.url(f"h{number}") for number in range(60)]
        window, idle = 5, 10
        stages = {
            "pages": lambda: ScanerNetworkResources(max_concurrent_requests=5000, window_size=window, scope=["example.com"])
            .process_network_sources(urls, ["example.com"], website.SUFFIXES),
            "resources": lambda: ScanerCredentials(max_concurrent_requests=5000, window_size=window, scope=["example.com"])
            .process_credentials([(url, url) for url in urls]),
        }
        for name, stage in stages.items():
            with self.subTest(stage=name):
                self.peak = 0
                with patch.object(website, "MAX_IDLE_CONNECTIONS", idle):
                    await stage()
                self.assertGreater(self.peak, 0)
                # The server notices a close a moment after the client, so up to one window may still be counted.
                self.assertLessEqual(self.peak, idle + 2 * window)

    async def test_the_connection_used_longest_ago_is_closed_first(self):
        with patch.object(website, "MAX_IDLE_CONNECTIONS", 2):
            connector = website.PublicDestinationConnector(keepalive_timeout=300)
            async with aiohttp.ClientSession(connector=connector) as session:
                async def connections_after(*hosts):
                    for host in hosts:
                        async with session.get(self.url(host)) as response:
                            await response.read()
                    return len(self.clients)

                self.assertEqual(await connections_after("a", "b", "a", "c"), 3)  # closes b, not a
                self.assertEqual(await connections_after("a"), 3)
                self.assertEqual(await connections_after("b"), 4)


class CookieTests(LocalSites):
    async def scan(self, *urls):
        """Outcomes of the page stage, which requests the URLs one after another."""
        scanner = ScanerNetworkResources(window_size=1, scope=["example.com"])
        await scanner.process_network_sources(list(urls), ["example.com"], website.SUFFIXES)
        return dict(scanner.outcomes)

    async def test_cookies_of_one_request_are_not_sent_with_the_next(self):
        # Cookies for the whole domain added up over the hosts a worker visited. With more than 8 KB of them other
        # hosts answered HTTP 400; a scan of 2,200 hosts lost 34 start pages and 168 of 1,800 secrets that way.
        received = []

        def answer(request):
            received.append(request.headers.get("Cookie"))
            return web.Response(text="x", headers={"Set-Cookie": f"session{len(received)}={'v' * 300}; Domain=example.com; Path=/"})

        self.answer = answer
        await self.scan(*[self.url(f"h{number}") for number in range(20)], self.url("h1") + "next")
        self.assertEqual(received, [None] * 21)

    async def test_a_redirect_that_checks_for_its_cookie_still_works(self):
        # The page sets a cookie and redirects, to itself or to another host of the domain, until the cookie comes back.
        for domain, target in (("", "shop"), ("; Domain=example.com", "www")):
            with self.subTest(target=target):
                def answer(request):
                    if "visited=1" in request.headers.get("Cookie", ""):
                        return web.Response(text="welcome")
                    return web.Response(status=302, headers={"Location": self.url(target),
                                                             "Set-Cookie": f"visited=1; Path=/{domain}"})

                self.answer = answer
                self.assertEqual(await self.scan(self.url("shop")), {"ok": 1})

    async def test_a_redirect_passes_a_cookie_only_to_the_hosts_it_is_meant_for(self):
        received = {}

        def answer(request):
            received[request.host.split(".")[0]] = request.headers.get("Cookie")
            if request.host.startswith("shop"):
                return web.Response(status=302, headers={"Location": self.url("www"), "Set-Cookie": "private=1; Path=/"})
            return web.Response(text="x")

        self.answer = answer
        self.assertEqual(await self.scan(self.url("shop")), {"ok": 1})
        self.assertEqual(received, {"shop": None, "www": None})

    async def test_a_cookie_name_never_reaches_the_log(self):
        # aiohttp logs a cookie name it does not accept, and a site can put anything into the name.
        marker = "PRIVATEFIXTUREONLY"
        for name in (f"{marker} tenant", f"{marker}ä", f"{marker}@tenant", f"{marker},x"):
            def answer(request):
                headers = {"Set-Cookie": f"{name}=1; Path=/"}
                if request.path == "/start":
                    return web.Response(status=302, headers={"Location": "/", **headers})
                return web.Response(text="x", headers=headers)

            self.answer = answer
            with self.subTest(name=name), self.assertLogs(level="INFO") as logs:
                logging.getLogger().info("a log line, so that assertLogs accepts a silent scan")
                await self.scan(self.url("shop"), self.url("shop") + "start")
                async with SubdomainScanner() as discovery:
                    async with (await discovery.session).get(self.url("shop")) as response:
                        await response.read()
                self.assertNotIn(marker, str(logs.output))


if __name__ == "__main__":
    unittest.main()
