"""Люди: кому какие группы доступны и с какими ключами.

У человека отдельный ключ на каждую группу (страну): по ключу xray узнаёт и человека, и куда вести трафик.
"""
import re
from urllib.parse import quote, urlencode

INBOUND_TAG = "people"
FLOW = "xtls-rprx-vision"


def is_shared(group):
    return group["enabled"] and group["people"] != "none"


def accessible_groups(state, person):
    """Общие группы плюс личные, с поправками, заданными для этого человека."""
    return [g for g in state["groups"]
            if is_shared(g) and person["overrides"].get(g["id"], g["people"] == "all")]


def email(person_id, group_id):
    """Имя ключа в xray: по нему работают маршруты и счётчики."""
    return f"{person_id}@{group_id}"


def split_email(value):
    person_id, _, group_id = value.partition("@")
    return person_id, group_id


def group_users(group):
    """Условие маршрута «все люди этой группы»: не меняется, когда людей добавляют и удаляют."""
    return f"regexp:@{re.escape(group['id'])}$"


def clients(state):
    return [{"id": person["keys"][group["id"]], "flow": FLOW, "email": email(person["id"], group["id"])}
            for person in state["people"] if person["enabled"]
            for group in accessible_groups(state, person)]


def inbound(state):
    server = state["peopleServer"]
    return {
        "tag": INBOUND_TAG, "listen": "0.0.0.0", "port": server["port"], "protocol": "vless",
        "settings": {"clients": clients(state), "decryption": "none"},
        "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
            "target": server["target"], "serverNames": [server["serverName"]],
            "privateKey": server["privateKey"], "shortIds": [server["shortId"]]}},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    }


def links(state, person):
    """→ [{group, name, link}] для подключения с устройства человека."""
    server = state["peopleServer"]
    query = urlencode({
        "encryption": "none", "flow": FLOW, "type": "tcp", "security": "reality", "sni": server["serverName"],
        "fp": "chrome", "pbk": server["publicKey"], "sid": server["shortId"]}, quote_via=quote)
    return [{"group": g["id"], "name": g["name"],
             "link": f"vless://{person['keys'][g['id']]}@{server['address']}:{server['port']}?{query}#{quote(g['name'])}"}
            for g in accessible_groups(state, person)]
