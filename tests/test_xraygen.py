"""Каждый протокол и транспорт должен приниматься настоящим xray."""
import json
import os
import subprocess
import tempfile
import unittest

from panel import links, xraygen
from panel.store import clean_node

XRAY = os.environ.get("XRAY_BIN", "")
UUID = "11111111-1111-4111-8111-111111111111"
KEY = "Fv5CF95rOwvzQFRjXtrBQzyIzfrZxrlxrPZcaF8-C1o"
A = "a.example.com:443"
VMESS = links.build_link(clean_node({"name": "vm", "protocol": "vmess", "address": "a.example.com", "uuid": UUID,
                                     "security": "tls", "network": "ws"}, "n1"))
LINKS = [
    f"vless://{UUID}@{A}?type=tcp&security=reality&sni=a.example.com&pbk={KEY}&flow=xtls-rprx-vision",
    f"vless://{UUID}@{A}?type=xhttp&security=tls&path=%2Fx&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D",
    f"vless://{UUID}@{A}?type=grpc&security=tls&serviceName=g",
    f"vless://{UUID}@{A}?type=httpupgrade&security=tls&path=%2Fx",
    VMESS,
    f"trojan://secret@{A}?type=tcp",
    f"ss://YWVzLTEyOC1nY206cA@{A}",
    f"socks5://user:pass@{A}",
    f"http://user:pass@{A}",
    f"hysteria2://secret@{A}?obfs=salamander&obfs-password=x",
]
OLD_RAW = [
    {"protocol": "vless", "settings": {"vnext": [{"address": "a.example.com", "port": 443, "users": [
        {"id": UUID, "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls"}},
    {"protocol": "socks", "settings": {"servers": [{"address": "a.example.com", "port": 1080, "users": [
        {"user": "u", "pass": "p"}]}]}},
]


@unittest.skipUnless(XRAY, "не задан XRAY_BIN")
class Outbounds(unittest.TestCase):
    def assert_accepted(self, node):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(xraygen.nodes_only([clean_node(node, "n1")]), f)
            f.flush()
            run = subprocess.run([XRAY, "run", "-test", "-c", f.name], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout[-500:])

    def test_links(self):
        for link in LINKS:
            with self.subTest(link[:60]):
                self.assert_accepted(links.parse_link(link))

    def test_raw_in_old_format(self):
        for raw in OLD_RAW:
            with self.subTest(raw["protocol"]):
                self.assert_accepted({"name": "raw", "raw": raw})
