"""Website sessions against a real local server that answers for any number of host names."""

import socket
import unittest
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
from aiohttp import web

from credentialthreat.core import website
from credentialthreat.core.credentialsearch import ScanerCredentials
from credentialthreat.core.networksearch import ScanerNetworkResources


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
            return web.Response(text="<p>page</p>", content_type="text/html")

        app = web.Application()
        app.router.add_get("/{path:.*}", page)
        self.runner = web.AppRunner(app, access_log=None)
        await self.runner.setup()
        self.addAsyncCleanup(self.runner.cleanup)
        listener = socket.create_server(("127.0.0.1", 0))
        await web.SockSite(self.runner, listener).start()
        self.port = listener.getsockname()[1]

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


if __name__ == "__main__":
    unittest.main()
