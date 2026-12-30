import json
import os
import tempfile
import unittest

from panel.store import MISSING_NODE_TTL, Store, ValidationError

NOW = 1_800_000_000


def server(name, address):
    return {"name": name, "protocol": "vless", "address": address, "uuid": "u"}


class SourceSync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.store = Store(self.dir)
        self.group = self.store.add_group({"name": "Авто"})
        self.sid = self.store.add_source({"url": "https://example.com/s", "group": self.group["id"]})["id"]
        self.sync(server("DE", "1.example.com"), server("NL", "2.example.com"))
        self.de, self.nl = [n["id"] for n in self.store.nodes]

    def sync(self, *servers, now=NOW):
        return self.store.sync_source(self.sid, list(servers), now)

    def test_repeat_changes_nothing(self):
        before = self.store.snapshot()
        self.assertEqual(self.sync(server("DE", "1.example.com"), server("NL", "2.example.com")),
                         {"added": 0, "removed": 0})
        self.assertEqual(self.store.state, before)

    def test_new_nodes_join_group(self):
        self.assertEqual(self.group["nodes"], [self.de, self.nl])

    def test_node_survives_address_change_by_name(self):
        self.sync(server("DE", "9.example.com"), server("NL", "2.example.com"))
        self.assertEqual(self.store.node(self.de)["address"], "9.example.com")

    def test_address_wins_over_name_when_names_shift(self):
        self.sync(server("DE", "2.example.com"))
        self.assertEqual(self.store.node(self.nl)["name"], "DE")
        self.assertTrue(self.store.node(self.de)["missingSince"])

    def test_user_choices_survive(self):
        self.store.update_node(self.de, {"name": "Моя", "enabled": False, "note": "x"})
        self.sync(server("DE-2", "1.example.com") | {"uuid": "new"}, server("NL", "2.example.com"))
        node = self.store.node(self.de)
        self.assertEqual((node["name"], node["enabled"], node["note"], node["uuid"]), ("Моя", False, "x", "new"))

    def test_missing_node_is_removed_only_after_ttl(self):
        self.sync(server("DE", "1.example.com"))
        self.sync(server("DE", "1.example.com"), now=NOW + MISSING_NODE_TTL)
        self.assertIsNotNone(self.store.node(self.nl))
        self.sync(server("DE", "1.example.com"), now=NOW + MISSING_NODE_TTL + 1)
        self.assertIsNone(self.store.node(self.nl))
        self.assertEqual(self.group["nodes"], [self.de])

    def test_returned_node_is_no_longer_missing(self):
        self.sync(server("DE", "1.example.com"))
        self.sync(server("DE", "1.example.com"), server("NL", "2.example.com"))
        self.assertEqual(self.store.node(self.nl)["missingSince"], 0)

    def test_foreign_nodes_untouched_and_delete_removes_own(self):
        own = self.store.add_node(server("Свой", "1.example.com"))
        self.sync(server("DE", "1.example.com"))
        self.store.delete_source(self.sid)
        self.assertEqual([n["id"] for n in self.store.nodes], [own["id"]])

    def test_reserve_link_is_dropped_with_its_group(self):
        reserve = self.store.add_group({"name": "БС", "port": 2, "direct": True, "backupFor": self.group["id"]})
        self.assertEqual(reserve["backupFor"], self.group["id"])
        self.store.delete_group(self.group["id"])
        self.assertIsNone(self.store.group(reserve["id"])["backupFor"])

    def test_state_reloads(self):
        self.store.save()
        self.assertEqual(Store(self.dir).state, self.store.state)


class Compatibility(unittest.TestCase):
    def test_state_of_previous_version_loads(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "state.json"), "w") as f:
                json.dump({"nodes": [server("A", "a.example.com") | {"id": "n1"}],
                           "groups": [{"id": "g1", "nodes": ["n1"]}], "settings": {"tspuInterval": 360}}, f)
            state = Store(d).state
            self.assertEqual((state["sources"], state["groups"][0]["nodes"]), ([], ["n1"]))
            self.assertEqual(state["settings"]["tspuInterval"], 360)

    def test_source_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as d:
            for bad in ({"url": "file:///etc/passwd"}, {"url": "https://e.com", "hwid": "a\r\nX: 1"}):
                with self.subTest(bad), self.assertRaises(ValidationError):
                    Store(d).add_source(bad)
