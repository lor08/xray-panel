import base64
import hashlib
import re
import tempfile
import time
import types
import unittest

import httpx

from panel import links, subscription
from panel.apps import Apps
from panel.store import Store, clean_people_server

BROWSER = {"User-Agent": "Mozilla/5.0", "Accept": "text/html,*/*"}


class Subscription(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(tmp.name)
        self.store.state["peopleServer"] = clean_people_server({
            "enabled": True, "address": "vpn.example.com", "serverName": "vpn.example.com", "publicKey": "K",
            "subscriptionUrl": "https://sub.example.com/", "title": "Семья"})
        nodes = [self.store.add_node({"name": f"БС {i}", "protocol": "vless", "address": f"{i}.example.com",
                                      "uuid": "service-key"})["id"] for i in (1, 2)]
        self.store.add_group({"name": "Финляндия", "port": 1, "people": "all"})
        self.direct = self.store.add_group({"name": "БС", "port": 2, "people": "selected", "direct": True, "nodes": nodes})
        self.mom = self.store.add_person({"name": "<b>Мама"})
        self.store.issue_keys()
        self.view = {"lastSeen": None, "used": 0, "countries": [{"name": "</script><b>", "ok": True}], "reserves": []}
        self.panel = types.SimpleNamespace(store=self.store, data_dir=tmp.name, events=[],
                                           load_json=lambda name, default: default, save_json=lambda name, data: None,
                                           person_view=lambda person: self.view, is_alive=lambda node: True)
        self.panel.event = lambda level, text: self.panel.events.append(text)
        self.panel.apps = Apps(self.panel)
        app = subscription.create_app(self.panel)
        self.http = httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test")
        self.addAsyncCleanup(self.http.aclose)

    async def names(self, person):
        response = await self.http.get("/s/" + person["token"], headers={"User-Agent": "Happ/3.13.0"})
        nodes, errors = links.parse_text(response.text)
        self.assertEqual(errors, [])
        return [n["name"] for n in nodes]

    async def test_app_gets_list_with_title(self):
        response = await self.http.get("/s/" + self.mom["token"])
        self.assertEqual(base64.b64decode(response.headers["profile-title"][7:]).decode(), "Семья")
        self.assertEqual(response.headers["ping-type"], "icmp")
        self.assertEqual(await self.names(self.mom), ["Финляндия"])

    async def test_browser_gets_page_with_escaped_name(self):
        page = (await self.http.get("/s/" + self.mom["token"], headers=BROWSER)).text
        self.assertIn("happ://add/https://sub.example.com/s/" + self.mom["token"], page)
        self.assertIn("&lt;b&gt;Мама", page)
        self.assertNotIn("</script><b>", page)
        self.assertIn("v2rayng://install-sub?url=https%3A%2F%2Fsub.example.com%2Fs%2F", page)
        self.assertIsNone(re.search(r"\$[a-z]", page))

    async def test_unknown_disabled_and_reissued_look_the_same(self):
        old = self.mom["token"]
        self.store.revoke_keys(self.mom["id"])
        self.store.issue_keys()
        dad = self.store.add_person({"name": "Папа", "enabled": False})
        self.store.issue_keys()
        answers = {(r.status_code, r.text) for r in
                   [await self.http.get("/s/" + t) for t in ("x", "%D1%8F", old, dad["token"])]}
        self.assertEqual(answers, {(404, "Not found")})

    async def test_nothing_else_is_public(self):
        for path in ("/", "/api/state", "/s/", "/docs", "/openapi.json"):
            self.assertEqual((await self.http.get(path)).status_code, 404, path)

    async def test_direct_servers_only_for_chosen_and_without_personal_key(self):
        dad = self.store.add_person({"name": "Папа", "overrides": {self.direct["id"]: True}})
        self.store.issue_keys()
        self.assertEqual(await self.names(self.mom), ["Финляндия"])
        self.assertEqual(await self.names(dad), ["Финляндия", "БС 1", "БС 2"])
        self.assertNotIn(self.direct["id"], dad["keys"])

    async def configs(self, person, agent):
        response = await self.http.get("/s/" + person["token"], headers={"User-Agent": agent})
        return response.json() if response.headers["content-type"] == "application/json" else None

    async def test_reserve_path_only_for_those_who_have_it(self):
        country = self.store.groups[0]
        self.store.update_group(self.direct["id"], {"backupFor": country["id"]})
        dad = self.store.add_person({"name": "Папа", "overrides": {self.direct["id"]: True}})
        self.store.issue_keys()
        for agent in ("Happ/3.13.0", "v2rayNG/2.3.15", "v2rayN/7.25.6"):
            self.assertIsNone(await self.configs(self.mom, agent), agent)
            names = [c["remarks"] for c in await self.configs(dad, agent)]
            self.assertEqual(names, ["Финляндия", "Финляндия + БС", "БС"], agent)
        self.assertIsNone(await self.configs(dad, "Streisand/1.0"))
        self.assertNotIn("service-key", (await self.http.get("/s/" + self.mom["token"])).text)

    async def test_silent_reserve_servers_go_last(self):
        first, second = self.direct["nodes"]
        self.panel.is_alive = lambda node: node == second
        self.store.update_group(self.direct["id"], {"backupFor": self.store.groups[0]["id"]})
        dad = self.store.add_person({"name": "Папа", "overrides": {self.direct["id"]: True}})
        self.store.issue_keys()
        mixed = (await self.configs(dad, "v2rayNG/2.3.15"))[1]
        servers = [o["settings"]["address"] for o in mixed["outbounds"] if o["tag"].startswith("reserve-")]
        self.assertEqual(servers, ["2.example.com", "1.example.com"])
        chain = [(b["selector"], b["fallbackTag"]) for b in mixed["routing"]["balancers"]]
        self.assertEqual(chain, [(["own"], "next-1"), (["reserve-0."], "next-2"), (["reserve-1."], "own")])

    async def test_happ_gets_nested_server_settings(self):
        self.store.update_group(self.direct["id"], {"backupFor": self.store.groups[0]["id"]})
        dad = self.store.add_person({"name": "Папа", "overrides": {self.direct["id"]: True}})
        self.store.issue_keys()
        for agent, key in (("Happ/3.13.0", "vnext"), ("v2rayN/7.25.6", "address")):
            for config in await self.configs(dad, agent):
                proxies = [o for o in config["outbounds"] if o["protocol"] == "vless"]
                self.assertTrue(proxies and all(key in o["settings"] for o in proxies), agent)

    async def test_status_shows_live_connection(self):
        path = f"/s/{self.mom['token']}/status"
        self.assertFalse((await self.http.get(path)).json()["online"])
        self.view["lastSeen"] = int(time.time())
        self.assertTrue((await self.http.get(path)).json()["online"])
        self.assertEqual((await self.http.get("/s/x/status")).status_code, 404)

    def github(self, digest):
        """Поддельный GitHub: в каждом выпуске все нужные файлы."""
        names = ("Happ.apk", "setup-Happ.x64.exe", "Happ.macOS.universal.dmg", "v2rayNG_2.3.15_universal.apk",
                 "v2rayN-windows-64.zip", "Happ_beta.apk")

        def answer(request):
            if request.url.host == "api.github.com":
                return httpx.Response(200, json={"tag_name": "1.0", "assets": [
                    {"name": n, "size": 3, "digest": digest, "browser_download_url": "https://files.example/" + n} for n in names]})
            return httpx.Response(200, content=b"app")
        return httpx.AsyncClient(transport=httpx.MockTransport(answer))

    async def test_app_is_served_from_copy(self):
        path = f"/s/{self.mom['token']}/app/happ-android"
        missing = await self.http.get(path)
        self.assertEqual(missing.headers["location"], "https://github.com/Happ-proxy/happ-android/releases/latest")
        async with self.github("sha256:" + hashlib.sha256(b"app").hexdigest()) as client:
            await self.panel.apps._update(client, "happ-android")
        copy = await self.http.get(path)
        self.assertEqual((copy.content, "Happ.apk" in copy.headers["content-disposition"]), (b"app", True))
        for wrong in ("/s/x/app/happ-android", f"/s/{self.mom['token']}/app/..%2Fstate.json"):
            self.assertEqual((await self.http.get(wrong)).status_code, 404)

    async def test_every_help_image_on_page_opens(self):
        base = f"/s/{self.mom['token']}"
        page = (await self.http.get(base, headers=BROWSER)).text
        images = set(re.findall(r'src="([^"]+/help/[^"]+)"', page))
        self.assertTrue(images)
        for path in images:
            response = await self.http.get(path)
            self.assertEqual((response.status_code, response.headers["content-type"]), (200, "image/webp"), path)
        name = next(iter(images)).rsplit("/", 1)[1]
        for wrong in (f"/s/x/help/{name}", f"{base}/help/..%2Fsubscription.py", f"{base}/help/none.webp"):
            self.assertEqual((await self.http.get(wrong)).status_code, 404, wrong)

    async def test_damaged_app_is_rejected(self):
        async with self.github("sha256:" + "0" * 64) as client:
            with self.assertRaises(ValueError):
                await self.panel.apps._update(client, "happ-android")
        self.assertIsNone(self.panel.apps.path("happ-android"))

    async def test_token_cannot_be_set_through_api(self):
        token = self.mom["token"]
        self.assertEqual(self.store.update_person(self.mom["id"], {"token": "guess"})["token"], token)
