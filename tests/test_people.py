"""Люди: доступ по группам и живое обновление xray без обрыва соединений."""
import asyncio
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import unittest
from unittest import mock

import httpx

from panel import health, people, xraygen
from panel.store import Store, ValidationError
from tests.test_panel import GEO, XRAY, WithXray, free_port, wait_port

SERVER = {"enabled": True, "address": "vpn.example.com", "serverName": "vpn.example.com"}


class Access(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.auto = self.group("Авто", "all")
        self.private = self.group("Личный NL", "selected")
        self.internal = self.group("Служебная", "none")

    def group(self, name, access):
        return self.store.add_group({"name": name, "port": self.store._free_port(), "people": access})["id"]

    def names(self, person):
        self.store.issue_keys()
        return [x["name"] for x in people.links(self.store.state, person)]

    def test_common_set_with_personal_changes(self):
        mom = self.store.add_person({"name": "Мама"})
        brother = self.store.add_person({"name": "Брат", "overrides": {
            self.auto: False, self.private: True, self.internal: True}})
        self.assertEqual(self.names(mom), ["Авто"])
        self.assertEqual(self.names(brother), ["Личный NL"])

    def test_every_key_is_unique(self):
        for name in ("Мама", "Брат"):
            self.store.add_person({"name": name, "overrides": {self.private: True}})
        self.store.issue_keys()
        ids = [c["id"] for c in people.clients(self.store.state)]
        self.assertEqual((len(ids), len(set(ids))), (4, 4))

    def test_key_returns_with_access_and_changes_on_reissue(self):
        mom = self.store.add_person({"name": "Мама"})
        self.store.issue_keys()
        key = mom["keys"][self.auto]
        mom = self.store.update_person(mom["id"], {"overrides": {self.auto: False}})
        self.assertEqual(self.names(mom), [])
        mom = self.store.update_person(mom["id"], {"overrides": {}, "keys": {self.auto: "forged"}})
        self.store.issue_keys()
        self.assertEqual(mom["keys"][self.auto], key)
        self.store.revoke_keys(mom["id"])
        self.store.issue_keys()
        self.assertNotEqual(mom["keys"][self.auto], key)

    def test_disabled_person_has_no_clients(self):
        self.store.add_person({"name": "Мама", "enabled": False})
        self.store.issue_keys()
        self.assertEqual(people.clients(self.store.state), [])

    def test_shared_group_never_falls_back_to_direct(self):
        self.assertEqual(self.store.group(self.auto)["fallback"], "block")

    def test_server_needs_address(self):
        from panel.store import clean_people_server
        with self.assertRaises(ValidationError):
            clean_people_server({"enabled": True})

    def test_people_inbound_only_in_server_mode(self):
        self.store.state["peopleServer"] = self.store.state["peopleServer"] | SERVER
        for mode in (False, True):
            tags = [i["tag"] for i in xraygen.build(self.store.state, mode)[0]["inbounds"]]
            self.assertEqual(people.INBOUND_TAG in tags, mode)


class CountryGroups(unittest.TestCase):
    def test_new_servers_join_their_country(self):
        def server(name, address):
            return {"name": name, "protocol": "vless", "address": address, "uuid": "u"}
        with tempfile.TemporaryDirectory() as d:
            store = Store(d)
            sid = store.add_source({"url": "https://e.com"})["id"]
            feed = [server("Германия 1", "a.e.com"), server("Германия 2", "b.e.com"), server("Япония", "c.e.com")]
            store.sync_source(sid, feed, 0)
            self.assertEqual([(g["name"], len(g["nodes"])) for g in store.add_groups_from_source(sid)],
                             [("Германия", 2), ("Япония", 1)])
            self.assertEqual(store.add_groups_from_source(sid), [])
            store.sync_source(sid, [*feed, server("Германия 3", "d.e.com")], 0)
            self.assertEqual([len(g["nodes"]) for g in store.groups], [3, 1])


@unittest.skipUnless(shutil.which("openssl"), "нужен openssl")
class LivePeople(WithXray):
    """Клиентский xray подключается по выданным ссылкам, выходы двух групп — разные локальные прокси."""
    transport = "tcp"
    frozen = ()

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.p = await self.panel(server_mode=True)
        self.exits = [await self.exit(name) for name in ("exit-A", "exit-B")]
        self.gids = []

        def configure():
            for i, port in enumerate(self.exits):
                node = self.p.store.add_node({"name": f"n{i}", "protocol": "http", "address": "127.0.0.1", "port": port})
                self.gids.append(self.p.store.add_group({
                    "name": f"G{i}", "port": free_port(), "nodes": [node["id"]], "people": "all", "routing": "geo"})["id"])
            self.mom = self.p.store.add_person({"name": "Мама"})["id"]
        await self.p.apply(configure)
        self.port = free_port()
        await self.p.set_people_server(SERVER | {"transport": self.transport, "address": "127.0.0.1", "port": self.port,
                                                  "target": f"127.0.0.1:{await self.mask_site()}"})
        await wait_port(self.port)

    async def mask_site(self):
        """REALITY при каждом подключении обращается к сайту-маске, поэтому нужен настоящий TLS 1.3."""
        cert, key = os.path.join(self.dir, "cert.pem"), os.path.join(self.dir, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=vpn.example.com",
                        "-addext", "subjectAltName=DNS:vpn.example.com"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2", "http/1.1"])
        context.load_cert_chain(cert, key)
        server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0, ssl=context)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def exit(self, name):
        """HTTP-прокси, который на любой запрос отвечает своим именем; /slow — бесконечный ответ."""
        async def handle(reader, writer):
            try:
                head = (await reader.readuntil(b"\r\n\r\n")).decode()
                if name in self.frozen:
                    await asyncio.sleep(30)
                if head.startswith("CONNECT"):
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    head = (await reader.readuntil(b"\r\n\r\n")).decode()
                writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + name.encode())
                while "/slow" in head:
                    writer.write(b".")
                    await writer.drain()
                    await asyncio.sleep(0.05)
                await writer.drain()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def connect(self, pid):
        """Запустить клиента со всеми ссылками человека → адреса локальных прокси."""
        from panel import links
        from panel.store import clean_node
        from panel.xray import Xray
        nodes = [clean_node(links.parse_link(x["link"]), f"c{i}")
                 for i, x in enumerate(people.links(self.p.store.state, self.p.store.person(pid)))]
        ports = [free_port() for _ in nodes]
        config = xraygen.nodes_only(nodes) | {
            "inbounds": [{"tag": f"i{i}", "listen": "127.0.0.1", "port": port, "protocol": "http"}
                         for i, port in enumerate(ports)],
            "routing": {"rules": [{"inboundTag": [f"i{i}"], "outboundTag": f"c{i}"} for i in range(len(ports))]}}
        client = Xray(XRAY, tempfile.mkdtemp(dir=self.dir), GEO, lambda *a: None)
        client.write_config(config)
        await client.start()
        self.addAsyncCleanup(client.stop)
        for port in ports:
            await wait_port(port)
        return [f"http://127.0.0.1:{port}" for port in ports]

    async def get(self, proxy, url="http://example.com/"):
        async with httpx.AsyncClient(trust_env=False, proxy=proxy, timeout=5) as client:
            try:
                return (await client.get(url)).text
            except httpx.HTTPError:
                return ""

    async def test_key_selects_country_and_traffic_is_counted(self):
        proxies = await self.connect(self.mom)
        await self.p._tick()
        self.assertEqual([await self.get(x) for x in proxies], ["exit-A", "exit-B"])
        await self.p._tick()
        status = self.p.status()["people"][self.mom]
        self.assertGreater(status["down"], 0)
        self.assertEqual(set(status["groups"]), set(self.gids))

    async def test_people_leave_frozen_server(self):
        self.p.store.state["settings"]["probeURL"] = "http://probe.example/"
        nodes = [n["id"] for n in self.p.store.nodes]
        await self.p.apply(lambda: self.p.store.update_group(self.gids[0], {"nodes": nodes}))
        proxy = (await self.connect(self.mom))[0]
        self.assertEqual(await self.get(proxy), "exit-A")
        self.frozen = ("exit-A",)
        self.addCleanup(self.p.health.stop)
        with mock.patch.multiple(health, SILENCE=1, PROBE_TIMEOUT=1, RECENT=0):
            for _ in range(8):
                page = asyncio.create_task(self.get(proxy))
                while not page.done():
                    await self.p._tick()
                    await asyncio.sleep(0.3)
                if page.result():
                    break
        self.assertEqual(page.result(), "exit-B")

    async def test_visited_sites_are_not_logged(self):
        proxies = await self.connect(self.mom)
        self.assertEqual(await self.get(proxies[0], "http://private-site.example/"), "exit-A")
        await asyncio.sleep(0.3)
        self.assertNotIn("private-site", json.dumps([list(self.p.xray.lines), self.p.connections()]))

    async def test_local_addresses_are_closed(self):
        proxies = await self.connect(self.mom)
        self.assertEqual(await self.get(proxies[0]), "exit-A")
        for host in ("127.0.0.1", "localhost"):
            await self.get(proxies[0], f"http://{host}:{self.web.server_port}/")
        self.assertEqual(self.web.seen, [])

    async def test_changes_do_not_disturb_others_and_removal_is_immediate(self):
        mom = await self.connect(self.mom)
        process = self.p.xray.proc
        received = {"mom": 0, "brother": 0}

        async def download(who, proxy):
            try:
                async with httpx.AsyncClient(trust_env=False, proxy=proxy, timeout=5) as client:
                    async with client.stream("GET", "http://example.com/slow") as response:
                        async for chunk in response.aiter_bytes():
                            received[who] += len(chunk)
            except httpx.HTTPError:
                pass

        tasks = [asyncio.create_task(download("mom", mom[0]))]
        brother_id = (await self.p.apply(lambda: self.p.store.add_person({"name": "Брат"})))["id"]
        brother = await self.connect(brother_id)
        self.assertEqual(await self.get(brother[1]), "exit-B")
        tasks.append(asyncio.create_task(download("brother", brother[0])))
        await asyncio.sleep(0.7)
        self.assertGreater(received["brother"], 0)

        await self.p.apply(lambda: self.p.store.update_person(brother_id, {"enabled": False}))
        await asyncio.sleep(0.3)
        at_removal = dict(received)
        await asyncio.sleep(0.7)
        self.assertEqual(received["brother"], at_removal["brother"])
        self.assertGreater(received["mom"], at_removal["mom"])
        self.assertEqual(await self.get(brother[1]), "")
        self.assertIs(self.p.xray.proc, process)
        for task in tasks:
            task.cancel()

    async def test_reissue_revokes_old_links(self):
        old = await self.connect(self.mom)
        await self.p.apply(lambda: self.p.store.revoke_keys(self.mom))
        self.assertEqual(await self.get(old[0]), "")
        self.assertEqual(await self.get((await self.connect(self.mom))[0]), "exit-A")


@unittest.skipUnless(shutil.which("openssl"), "нужен openssl")
class LivePeopleXhttp(LivePeople):
    transport = "xhttp"

    async def test_parallel_requests_share_one_connection(self):
        opened = 0

        async def relay(reader, writer):
            nonlocal opened
            opened += 1
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.port)

            async def pump(source, target):
                try:
                    while data := await source.read(65536):
                        target.write(data)
                        await target.drain()
                except OSError:
                    pass
                finally:
                    target.close()
            await asyncio.gather(pump(reader, up_writer), pump(up_reader, writer))

        counter = await asyncio.start_server(relay, "127.0.0.1", 0)
        self.addCleanup(counter.close)
        self.p.store.state["peopleServer"]["port"] = counter.sockets[0].getsockname()[1]
        proxies = await self.connect(self.mom)
        answers = await asyncio.gather(*(self.get(proxies[0]) for _ in range(20)))
        self.assertEqual((answers, opened), (["exit-A"] * 20, 1))
