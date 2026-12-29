"""Проверки с настоящим xray: XRAY_BIN=/путь/к/xray."""
import asyncio
import http.server
import json
import os
import shutil
import random
import socket
import tempfile
import threading
import unittest
from unittest import mock

import httpx

from panel import xraygen
from panel.core import Panel

XRAY = os.environ.get("XRAY_BIN", "")
GEO = os.environ.get("XRAY_BUNDLED_GEO") or os.path.dirname(XRAY)
UUID = "11111111-1111-4111-8111-111111111111"
SERVER = f"vless://{UUID}@de.example.com:443?type=tcp&security=tls&sni=de.example.com#DE"
REJECTED = f"vless://{UUID}@nl.example.com:443?type=tcp&security=reality&pbk=bad#NL"


def free_port():
    """Ниже 32768: порты выше система раздаёт исходящим соединениям и могла бы занять до запуска xray."""
    while True:
        port = random.randrange(20000, 32000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass


class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.seen.append(dict(self.headers))
        status, body = self.server.reply
        self.send_response(status)
        self.send_header("subscription-userinfo", "upload=1; download=2; total=0; expire=1799141762")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@unittest.skipUnless(XRAY, "не задан XRAY_BIN")
class WithXray(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        ports = mock.patch.multiple(xraygen, API_PORT=free_port(), METRICS_PORT=free_port(), TEST_PORT_BASE=free_port())
        ports.start()
        self.addCleanup(ports.stop)
        self.web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
        self.web.seen, self.web.reply = [], (200, SERVER)
        threading.Thread(target=self.web.serve_forever, daemon=True).start()
        self.addCleanup(self.web.server_close)
        self.addCleanup(self.web.shutdown)
        self.url = f"http://127.0.0.1:{self.web.server_port}/secret-token"

    async def panel(self, server_mode=False):
        panel = Panel(self.dir, XRAY, GEO, server_mode=server_mode)
        await panel.xray.detect_version()
        self.addAsyncCleanup(panel.xray.stop)
        return panel

    async def add_source(self, panel, **fields):
        s = await panel.apply(lambda: panel.store.add_source({"url": self.url, **fields}))
        return s["id"], await panel.sources.refresh(s["id"])


class SourceRefresh(WithXray):
    async def test_loads_nodes_and_sends_device_headers(self):
        panel = await self.panel()
        _, status = await self.add_source(panel, hwid="pc-1", userAgent="Happ/3.13.0")
        self.assertEqual((status["error"], status["count"], status["usage"]["expire"]), ("", 1, 1799141762))
        headers = {k.lower(): v for k, v in self.web.seen[0].items()}
        self.assertEqual((headers["x-hwid"], headers["user-agent"]), ("pc-1", "Happ/3.13.0"))

    async def test_unchanged_feed_does_not_restart_xray(self):
        panel = await self.panel()
        sid, _ = await self.add_source(panel)
        process = panel.xray.proc
        await panel.sources.refresh(sid)
        self.assertIs(panel.xray.proc, process)
        self.web.reply = (200, SERVER.replace(UUID, UUID.replace("1111-4", "2222-4")))
        await panel.sources.refresh(sid)
        self.assertIsNot(panel.xray.proc, process)

    async def test_bad_server_does_not_block_others(self):
        self.web.reply = (200, SERVER + "\n" + REJECTED)
        panel = await self.panel()
        _, status = await self.add_source(panel)
        self.assertEqual([n["name"] for n in panel.store.nodes], ["DE"])
        self.assertTrue(status["notes"][0].startswith("NL:"))

    async def test_failure_keeps_nodes_and_hides_url(self):
        panel = await self.panel()
        sid, _ = await self.add_source(panel)
        for reply in ((500, ""), (200, ""), (200, "vless://0@0.0.0.0:1#Лимит устройств")):
            self.web.reply = reply
            status = await panel.sources.refresh(sid)
            self.assertTrue(status["error"])
            self.assertNotIn("secret-token", json.dumps(status) + json.dumps(list(panel.events)))
            self.assertEqual(len(panel.store.nodes), 1)


class LocalAccess(WithXray):
    """Доступ к веб-серверу на 127.0.0.1 через прокси группы."""

    async def fetch(self, server_mode, host, **routing):
        self.web.reply = (200, "local page")
        panel = await self.panel(server_mode)
        port = free_port()

        def configure():
            panel.store.add_group({"port": port, "routing": "geo"})
            panel.store.state["routing"].update(routing)
        await panel.apply(configure)
        await wait_port(port)
        async with httpx.AsyncClient(trust_env=False, proxy=f"http://127.0.0.1:{port}", timeout=8) as client:
            try:
                response = await client.get(f"http://{host}:{self.web.server_port}/")
                return response.text
            except httpx.HTTPError:
                return ""

    async def test_home_mode_allows(self):
        self.assertEqual(await self.fetch(False, "127.0.0.1"), "local page")

    async def test_server_mode_blocks_ip(self):
        self.assertNotIn("local page", await self.fetch(True, "127.0.0.1"))
        self.assertEqual(self.web.seen, [])

    async def test_server_mode_blocks_domain_even_if_routed_direct(self):
        await self.fetch(True, "localhost", directDomains=["full:localhost"])
        self.assertEqual(self.web.seen, [])

    async def test_home_mode_reaches_same_domain(self):
        """Контроль: без режима сервера тот же запрос проходит."""
        self.assertEqual(await self.fetch(False, "localhost", directDomains=["full:localhost"]), "local page")

    async def test_server_mode_listens_on_loopback_only(self):
        panel = await self.panel(True)
        panel.store.add_group({"port": 7891})
        panel.store.state["settings"]["dnsPort"] = 5353
        config, _ = panel._build()
        self.assertEqual({i["listen"] for i in config["inbounds"]}, {"127.0.0.1"})

    async def test_server_mode_refuses_old_xray(self):
        panel = await self.panel(True)
        panel.xray.version = "26.3.27"
        with self.assertRaisesRegex(RuntimeError, "26.12.22"):
            panel._require_safe_xray()


async def wait_port(port):
    for _ in range(50):
        try:
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.close()
            return
        except OSError:
            await asyncio.sleep(0.1)
    raise AssertionError(f"порт {port} не открылся")
