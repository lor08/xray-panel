"""Люди: кому какие группы доступны и с какими ключами.

У человека отдельный ключ на каждую группу (страну): по ключу xray узнаёт и человека, и куда вести трафик.
"""
import json
import re
from urllib.parse import quote, urlencode

from .links import build_link

INBOUND_TAG = "people"
# TCP открывает TLS-соединение на каждый запрос, XHTTP ведёт много запросов в одном: ТСПУ считает соединения.
# Без явного предела приложение само решает, сколько соединений открыть: Happ открывал сотни,
# и провайдер на несколько минут переставал пропускать порт 443 этого сервера.
SINGLE_CONNECTION = {"xmux": {"maxConnections": 1, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}}
TRANSPORTS = {
    "tcp": {"flow": "xtls-rprx-vision", "stream": {"network": "tcp"}, "query": {"type": "tcp"}},
    "xhttp": {"flow": "", "stream": {"network": "xhttp", "xhttpSettings": {"path": "/"}},
              "query": {"type": "xhttp", "path": "/", "mode": "auto",
                        "extra": json.dumps(SINGLE_CONNECTION, separators=(",", ":"))}},
}


def is_shared(group):
    return group["enabled"] and group["people"] != "none"


def accessible_groups(state, person):
    """Общие группы плюс личные, с поправками, заданными для этого человека."""
    return [g for g in state["groups"]
            if is_shared(g) and person["overrides"].get(g["id"], g["people"] == "all")]


def keyed_groups(state, person):
    """Группы, куда человек ходит через этот сервер по своему ключу."""
    return [g for g in accessible_groups(state, person) if not g["direct"]]


def email(person_id, group_id):
    """Имя ключа в xray: по нему работают маршруты и счётчики."""
    return f"{person_id}@{group_id}"


def split_email(value):
    person_id, _, group_id = value.partition("@")
    return person_id, group_id


def group_users(group):
    """Условие маршрута «все люди этой группы»: не меняется, когда людей добавляют и удаляют."""
    return f"regexp:@{re.escape(group['id'])}$"


def _transport(state):
    return TRANSPORTS[state["peopleServer"]["transport"]]


def clients(state):
    flow = _transport(state)["flow"]
    return [{"id": person["keys"][group["id"]], "flow": flow, "email": email(person["id"], group["id"])}
            for person in state["people"] if person["enabled"]
            for group in keyed_groups(state, person)]


def inbound(state):
    server = state["peopleServer"]
    return {
        "tag": INBOUND_TAG, "listen": "0.0.0.0", "port": server["port"], "protocol": "vless",
        "settings": {"clients": clients(state), "decryption": "none"},
        "streamSettings": _transport(state)["stream"] | {"security": "reality", "realitySettings": {
            "target": server["target"], "serverNames": [server["serverName"]],
            "privateKey": server["privateKey"], "shortIds": [server["shortId"]]}},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    }


def links(state, person):
    """→ [{group, name, link}] для подключения с устройства человека."""
    return [item for group in accessible_groups(state, person)
            for item in (_direct_links(state, group) if group["direct"] else [_own_link(state, person, group)])]


def _direct_links(state, group):
    """Сами серверы группы, в обход этого: ключ сервиса общий, личного отключения нет."""
    nodes = [n for n in state["nodes"] if n["id"] in group["nodes"] and n["enabled"]]
    items = []
    for n in nodes:
        name = n["name"] if len(nodes) > 1 else group["name"]
        link = build_link(n | {"name": name})
        if link:
            items.append({"group": group["id"], "name": name, "link": link})
    return items


def _own_link(state, person, group):
    server = state["peopleServer"]
    transport = _transport(state)
    params = transport["query"] | {
        "encryption": "none", "security": "reality", "sni": server["serverName"],
        "fp": "chrome", "pbk": server["publicKey"], "sid": server["shortId"]}
    if transport["flow"]:
        params["flow"] = transport["flow"]
    query = urlencode(params, quote_via=quote)
    key, name = person["keys"][group["id"]], group["name"]
    return {"group": group["id"], "name": name,
            "link": f"vless://{key}@{server['address']}:{server['port']}?{query}#{quote(name)}"}
