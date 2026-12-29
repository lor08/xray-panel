import base64
import tempfile
import types
import unittest

import httpx

from panel import links, subscription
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
        app = subscription.create_app(types.SimpleNamespace(store=self.store))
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

    async def test_token_cannot_be_set_through_api(self):
        token = self.mom["token"]
        self.assertEqual(self.store.update_person(self.mom["id"], {"token": "guess"})["token"], token)
