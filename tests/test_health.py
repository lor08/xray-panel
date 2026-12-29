"""Узел перестал отвечать: панель замечает это по трафику людей и уводит группу на живой."""
import asyncio
import time
import types
import unittest
from unittest import mock

import httpx

from panel import health
from panel.health import Health, Result
from tests.test_panel import WithXray, free_port, wait_port


def checked(**delays):
    """Health, где узлы уже проверены: число — задержка, None — нерабочий."""
    h = Health(types.SimpleNamespace())
    for tag, delay in delays.items():
        h.results[tag] = Result(delay is not None, delay, 1, "")
    return h


class Fastest(unittest.TestCase):
    def test_stays_until_other_is_noticeably_faster(self):
        h = checked(a=200, b=160, c=90)
        self.assertEqual(h.fastest(["a", "b"], "a"), "a")
        self.assertEqual(h.fastest(["a", "b", "c"], "a"), "c")
        self.assertEqual(checked(a=40, b=10).fastest(["a", "b"], "a"), "a")

    def test_leaves_dead_node_at_once(self):
        self.assertEqual(checked(a=None, b=900).fastest(["a", "b"], "a"), "b")

    def test_unchecked_node_is_better_than_nothing(self):
        self.assertEqual(checked(a=None).fastest(["a", "b"], "a"), "b")
        self.assertIsNone(checked(a=None).fastest(["a"], "a"))


class Traffic(unittest.TestCase):
    def due(self, h, samples, step=2):
        found = []
        for i, used in enumerate(samples):
            found = h.watch_traffic({"g": used}, {}, 1000 + i * step)
        return dict(found).get("g")

    def test_silence_calls_for_fresh_check(self):
        self.assertEqual(self.due(checked(), [(500, 0)] * 5), health.RECENT)

    def test_answers_or_single_packet_do_not(self):
        self.assertEqual(self.due(checked(), [(500, 0)] * 3 + [(500, 9)] + [(500, 0)] * 2), health.IN_USE)
        self.assertEqual(self.due(checked(), [(500, 0)] + [(0, 0)] * 6), health.IN_USE)

    def test_silent_node_is_seen_behind_answering_proxy(self):
        h = checked()
        for i in range(5):
            found = h.watch_traffic({"g": (500, 39)}, {"n": (500, 0)}, 1000 + i * 2)
        self.assertIn(("n", health.RECENT), found)

    def test_idle_group_is_not_checked(self):
        self.assertIsNone(self.due(checked(), [(500, 500)] + [(0, 0)] * 40))


class LiveSwitch(WithXray):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.down = set()
        self.p = await self.panel()
        self.exits = [await self.exit(name) for name in "AB"]
        self.port = free_port()

        def configure():
            self.p.store.state["settings"] |= {"probeURL": "http://probe.example/", "probeInterval": 3600}
            self.ids = [self.p.store.add_node({"name": name, "protocol": "http", "address": "127.0.0.1", "port": port})["id"]
                        for name, port in zip("AB", self.exits)]
            self.gid = self.p.store.add_group({"name": "Авто", "port": self.port, "nodes": self.ids, "strategy": "leastPing",
                                               "fallback": "block", "routing": "all"})["id"]
        await self.p.apply(configure)
        await wait_port(self.port)
        for name, value in {"SILENCE": 1, "PROBE_TIMEOUT": 1, "RECENT": 0}.items():
            patch = mock.patch.object(health, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for _ in range(50):
            await self.p._tick()
            if all(self.p.health.alive(t) for t in self.ids):
                break
            await asyncio.sleep(0.1)
        self.first = self.p.active[self.gid]
        self.other = next(t for t in self.ids if t != self.first)
        self.addCleanup(self.p.health.stop)

    async def exit(self, name):
        """Прокси, который отвечает своим именем, а «упав», молча держит соединение."""
        async def handle(reader, writer):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                if name in self.down:
                    await asyncio.sleep(30)
                if head.startswith(b"CONNECT"):
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + name.encode())
                await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    def name(self, tag):
        return self.p.store.node(tag)["name"]

    async def get(self):
        async with httpx.AsyncClient(trust_env=False, proxy=f"http://127.0.0.1:{self.port}", timeout=1) as client:
            try:
                return (await client.get("http://site.example/")).text
            except httpx.HTTPError:
                return ""

    async def browse(self, seconds, until=None):
        """Человек обновляет страницу, панель следит. → за сколько секунд пришёл нужный ответ."""
        start = time.time()
        while time.time() - start < seconds:
            pages = [asyncio.create_task(self.get()) for _ in range(2)]
            for _ in range(3):
                await self.p._tick()
                await asyncio.sleep(0.35)
            if until in [await page for page in pages]:
                return time.time() - start
        return None

    async def test_moves_to_live_node_and_back_to_work(self):
        self.assertEqual(await self.get(), self.name(self.first))
        self.down.add(self.name(self.first))
        self.assertIsNotNone(await self.browse(15, until=self.name(self.other)))
        self.assertIs(self.p.health.alive(self.first), False)
        self.down.clear()
        self.p.health._retry[self.first][0] = 0
        for _ in range(30):
            await self.p._tick()
            if self.p.health.alive(self.first):
                break
            await asyncio.sleep(0.1)
        self.assertIs(self.p.health.alive(self.first), True)

    async def test_own_outage_does_not_condemn_nodes(self):
        self.down.update("AB")
        await self.browse(5)
        self.assertEqual([self.p.health.alive(t) for t in self.ids], [True, True])
        self.assertEqual(self.p.active[self.gid], self.first)
        self.assertEqual(sum("пропала связь" in e["text"] for e in self.p.events), 1)
