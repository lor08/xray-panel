import base64
import json
import unittest

from panel import feed, links, xraygen
from panel.store import clean_node

REALITY = {"tag": "proxy", "protocol": "vless",
           "settings": {"vnext": [{"address": "de.example.com", "port": 443, "users": [
               {"id": "11111111-1111-4111-8111-111111111111", "encryption": "none", "flow": ""}]}]},
           "streamSettings": {"network": "xhttp", "security": "reality",
                              "xhttpSettings": {"path": "/x", "host": "de.example.com", "mode": "packet-up",
                                                "extra": {"xPaddingBytes": "100-1000"}},
                              "realitySettings": {"serverName": "de.example.com", "publicKey": "KEY",
                                                  "fingerprint": "firefox"}}}


def at(address, **stream):
    outbound = json.loads(json.dumps(REALITY))
    outbound["settings"]["vnext"][0]["address"] = address
    outbound["streamSettings"].update(stream)
    return outbound


def profile(name, *outbounds):
    return {"remarks": name, "outbounds": [*outbounds, {"tag": "direct", "protocol": "freedom"}]}


class XrayJson(unittest.TestCase):
    def test_server_keeps_country_name_when_also_in_common_profile(self):
        de, nl = at("de.example.com"), at("nl.example.com")
        nodes, _ = feed.parse(json.dumps([profile("Авто", de, nl), profile("Германия", de), profile("Нидерланды", nl)]))
        self.assertEqual([n["name"] for n in nodes], ["Германия", "Нидерланды"])

    def test_outbound_survives_round_trip(self):
        nodes, _ = feed.parse(json.dumps(profile("Германия", REALITY)))
        rebuilt = xraygen.node_outbound(clean_node(nodes[0], "n1"))
        self.assertIsNone(nodes[0].get("raw"))
        self.assertEqual(rebuilt["streamSettings"]["xhttpSettings"], REALITY["streamSettings"]["xhttpSettings"])
        self.assertEqual(rebuilt["streamSettings"]["realitySettings"]["publicKey"], "KEY")

    def test_unknown_parameters_are_kept_as_raw(self):
        outbound = at("de.example.com", finalmask={"tcp": [{"type": "x"}]})
        nodes, _ = feed.parse(json.dumps(profile("Германия", outbound)))
        self.assertEqual(nodes[0]["raw"]["streamSettings"]["finalmask"], {"tcp": [{"type": "x"}]})
        self.assertEqual(nodes[0]["address"], "de.example.com")

    def test_dialer_chain_is_skipped_with_reason(self):
        chained = at("a.example.com", sockopt={"dialerProxy": "other"})
        nodes, errors = feed.parse(json.dumps(profile("Германия", chained, REALITY)))
        self.assertEqual(len(nodes), 1)
        self.assertIn("цепочки", errors[0])

    def test_malformed_json(self):
        for text in ("[1]", "{bad", '[{"outbounds":[{"protocol":"vless","settings":{"vnext":[]}}]}]'):
            with self.subTest(text), self.assertRaises(feed.FeedError):
                feed.parse(text)


class Links(unittest.TestCase):
    def test_placeholder_message_reaches_user(self):
        text = "vless://0@0.0.0.0:1?type=tcp#Приложение не поддерживается"
        with self.assertRaisesRegex(feed.FeedError, "Приложение не поддерживается"):
            feed.parse(base64.b64encode(text.encode()).decode())

    def test_local_socks_is_not_a_placeholder(self):
        self.assertEqual(feed.parse("socks5://127.0.0.1:1080#local")[0][0]["port"], 1080)

    def test_xhttp_extra_round_trip(self):
        nodes, _ = feed.parse(json.dumps(profile("Германия", REALITY)))
        link = links.build_link(clean_node(nodes[0], "n1"))
        self.assertEqual(links.parse_link(link)["extra"], {"xPaddingBytes": "100-1000"})

    def test_hysteria2(self):
        n = links.parse_link("hysteria2://user:p%40ss@hy.example.com:8443?sni=s.example.com&obfs=salamander&obfs-password=x#HY")
        self.assertEqual((n["protocol"], n["port"], n["name"]), ("hysteria", 8443, "HY"))
        self.assertEqual(n["raw"]["streamSettings"]["hysteriaSettings"]["auth"], "user:p@ss")
        with self.assertRaises(ValueError):
            links.parse_link("hy2://a@h.example.com?insecure=1")
