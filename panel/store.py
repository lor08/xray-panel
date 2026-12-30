"""Состояние панели: узлы, группы, маршрутизация, настройки (data/state.json)."""
import copy
import json
import os
import re
import secrets
import uuid

from . import people

NODE_DEFAULTS = {
    "name": "", "enabled": True, "note": "",
    "protocol": "vless", "address": "", "port": 443,
    "uuid": "", "flow": "", "encryption": "none", "alterId": 0,
    "password": "", "method": "", "username": "",
    "network": "tcp", "security": "none",
    "sni": "", "fingerprint": "chrome", "alpn": "", "allowInsecure": False,
    "publicKey": "", "shortId": "", "spiderX": "",
    "path": "", "host": "", "serviceName": "", "mode": "",
    "extra": None,  # дополнительные параметры XHTTP
    "raw": None,
    # узел из источника: чей он, как назывался там и когда оттуда пропал
    "source": "", "sourceName": "", "sourceProfile": "", "missingSince": 0,
}

SOURCE_DEFAULTS = {
    "name": "", "enabled": True, "url": "", "userAgent": "v2rayN/7.0", "hwid": "",
    "interval": 6,  # часы
    "group": "",  # куда добавлять новые узлы ("" — никуда)
}

# Пропавший из подписки узел держим неделю: сервисы иногда отдают неполный список,
# а вместе с узлом потерялось бы его место в группах.
MISSING_NODE_TTL = 7 * 86400
# Что при обновлении остаётся за пользователем, а не берётся из подписки.
USER_NODE_FIELDS = ("name", "enabled", "note")

GROUP_DEFAULTS = {
    "name": "", "enabled": True, "listen": "0.0.0.0", "port": 7891, "udp": True,
    "nodes": [], "strategy": "priority", "fallback": "direct", "pinned": None,
    "routing": "geo", "username": "", "password": "",
    "people": "none",  # кому из людей доступна: none | all | selected
    "direct": False,  # людям выдаются сами серверы группы, в обход этого
    "backupFor": None,  # id группы, которую эта подстраховывает на устройстве человека (только при direct)
    "autoFrom": None,  # {"source", "profile"}: новые серверы этой страны добавляются сами
}

PERSON_DEFAULTS = {
    "name": "", "enabled": True, "note": "",
    "overrides": {},  # id группы → True/False: отличия от общего набора
    "keys": {},  # id группы → UUID, выдаёт панель
    "token": "",  # секретная часть адреса подписки, выдаёт панель
}

PEOPLE_SERVER_DEFAULTS = {
    "enabled": False, "port": 443,
    "address": "",  # куда подключаются устройства
    "serverName": "", "target": "",  # маскировка REALITY
    "transport": "tcp",
    "hostApps": True,  # держать копии приложений на сервере
    "subscriptionUrl": "", "title": "VPN",  # адрес и название подписок
    "privateKey": "", "publicKey": "", "shortId": "",
}

ROUTING_DEFAULTS = {
    "directDomains": [], "proxyDomains": [], "blockDomains": [],
    "directIPs": [], "blockAds": False,
}

SETTINGS_DEFAULTS = {
    "probeURL": "https://www.gstatic.com/generate_204",
    "probeInterval": 30,
    "logLevel": "warning",
    "dns": ["https://1.1.1.1/dns-query", "8.8.8.8"],
    "dnsDirect": [],  # серверы для российских доменов, ходят напрямую
    "dnsGroup": "",  # через какую группу ходят остальные DNS-серверы ("" — напрямую)
    "dnsPort": 0,  # DNS-сервер для локальной сети (0 — выключен)
    "tspuInterval": 360,
    "geoipURL": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
    "geositeURL": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
}

PEOPLE_ACCESS = ("none", "all", "selected")
FIRST_GROUP_PORT = 7891
STRATEGIES = ("priority", "leastPing", "random")
PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "socks", "http")
PEOPLE_TRANSPORTS = ("tcp", "xhttp")
NETWORKS = ("tcp", "ws", "grpc", "xhttp", "httpupgrade")
SECURITIES = ("none", "tls", "reality")


class ValidationError(Exception):
    pass


def new_id(prefix, taken):
    while True:
        i = prefix + secrets.token_hex(3)
        if i not in taken:
            return i


def _merge(defaults, data):
    out = copy.deepcopy(defaults)
    for k in defaults:
        if k in data and (data[k] is not None or k in ("raw", "pinned", "autoFrom")):
            out[k] = data[k]
    return out


def _as_list(v):
    if isinstance(v, str):
        v = v.replace(",", "\n").splitlines()
    return [str(x).strip() for x in (v or []) if str(x).strip()]


def clean_node(data, nid):
    n = _merge(NODE_DEFAULTS, data)
    n["id"] = nid
    n["name"] = str(n["name"]).strip() or n["address"] or nid
    if n["raw"] in ("", {}):
        n["raw"] = None
    if isinstance(n["raw"], str):
        try:
            n["raw"] = json.loads(n["raw"])
        except ValueError as e:
            raise ValidationError(f"JSON outbound не разбирается: {e}")
    if n["raw"] is not None and not isinstance(n["raw"], dict):
        raise ValidationError("JSON outbound должен быть объектом")
    if n["raw"] is None:
        if n["protocol"] not in PROTOCOLS:
            raise ValidationError(f"Неизвестный протокол {n['protocol']}")
        if n["network"] not in NETWORKS:
            raise ValidationError(f"Неизвестный транспорт {n['network']}")
        if n["security"] not in SECURITIES:
            raise ValidationError(f"Неизвестная безопасность {n['security']}")
        n["address"] = str(n["address"]).strip()
        if not n["address"]:
            raise ValidationError("Не указан адрес сервера")
        try:
            n["port"] = int(n["port"])
            n["alterId"] = int(n["alterId"] or 0)
        except (TypeError, ValueError):
            raise ValidationError("Порт должен быть числом")
        if not 0 < n["port"] < 65536:
            raise ValidationError("Порт вне диапазона 1–65535")
        if n["protocol"] in ("vless", "vmess") and not n["uuid"]:
            raise ValidationError("Не указан UUID")
        if n["protocol"] in ("trojan", "shadowsocks") and not n["password"]:
            raise ValidationError("Не указан пароль")
        if n["security"] == "reality" and not n["publicKey"]:
            raise ValidationError("Для Reality нужен publicKey")
    if n["extra"] in ("", {}):
        n["extra"] = None
    if n["extra"] is not None and not isinstance(n["extra"], dict):
        raise ValidationError("extra должен быть JSON-объектом")
    n["enabled"] = bool(n["enabled"])
    n["allowInsecure"] = bool(n["allowInsecure"])
    return n


def clean_source(data, sid):
    s = _merge(SOURCE_DEFAULTS, data)
    s["id"] = sid
    for key in ("name", "url", "userAgent", "hwid", "group"):
        s[key] = str(s[key]).strip()
    if not s["url"].startswith(("http://", "https://")):
        raise ValidationError("Адрес подписки должен начинаться с http:// или https://")
    if not (s["userAgent"] + s["hwid"]).isascii() or not (s["userAgent"] + s["hwid"]).isprintable():
        raise ValidationError("User-Agent и HWID: только латиница, цифры и знаки")
    s["userAgent"] = s["userAgent"] or SOURCE_DEFAULTS["userAgent"]
    s["name"] = s["name"] or "Подписка"
    try:
        s["interval"] = max(1, int(s["interval"]))
    except (TypeError, ValueError):
        raise ValidationError("Интервал обновления должен быть числом")
    s["enabled"] = bool(s["enabled"])
    return s


def clean_person(data, pid, groups):
    p = _merge(PERSON_DEFAULTS, data)
    p["id"] = pid
    p["name"] = str(p["name"]).strip()
    if not p["name"]:
        raise ValidationError("Введите имя")
    p["note"] = str(p["note"]).strip()
    p["enabled"] = bool(p["enabled"])
    p["token"] = str(p["token"])
    known = {g["id"] for g in groups}
    p["overrides"] = {gid: bool(v) for gid, v in p["overrides"].items() if gid in known}
    p["keys"] = {gid: str(v) for gid, v in p["keys"].items() if gid in known}
    return p


def clean_people_server(data):
    s = _merge(PEOPLE_SERVER_DEFAULTS, data)
    for key in ("address", "serverName", "target", "privateKey", "publicKey", "shortId",
                "subscriptionUrl", "title"):
        s[key] = str(s[key]).strip()
    try:
        s["port"] = int(s["port"])
    except (TypeError, ValueError):
        raise ValidationError("Порт должен быть числом")
    if not 1 <= s["port"] <= 65535:
        raise ValidationError("Порт вне диапазона 1–65535")
    if s["transport"] not in PEOPLE_TRANSPORTS:
        raise ValidationError("Неизвестный транспорт")
    s["hostApps"] = bool(s["hostApps"])
    s["enabled"] = bool(s["enabled"])
    if s["enabled"] and not (s["address"] and s["serverName"]):
        raise ValidationError("Укажите адрес сервера и домен маскировки")
    s["subscriptionUrl"] = s["subscriptionUrl"].rstrip("/")
    if s["subscriptionUrl"] and not s["subscriptionUrl"].startswith("https://"):
        raise ValidationError("Адрес подписок должен начинаться с https://")
    s["title"] = s["title"] or PEOPLE_SERVER_DEFAULTS["title"]
    if s["serverName"] and not s["target"]:
        s["target"] = s["serverName"] + ":443"
    return s


def _profile(data):
    """Страна узла: из Xray JSON или из названия без номера («Германия 2» → «Германия»)."""
    return data.get("sourceProfile") or re.sub(r"[\s#№-]*\d+$", "", data["name"]).strip() or data["name"]


def _endpoint(node):
    """По этому признаку узнаём тот же сервер после обновления подписки."""
    return node["protocol"], node["address"], node["port"], node["network"]


def _auto_from(node):
    return {"source": node["source"], "profile": node["sourceProfile"]}


def clean_group(data, gid, node_ids):
    g = _merge(GROUP_DEFAULTS, data)
    g["id"] = gid
    g["name"] = str(g["name"]).strip() or gid
    try:
        g["port"] = int(g["port"])
    except (TypeError, ValueError):
        raise ValidationError("Порт должен быть числом")
    if not 1 <= g["port"] <= 65535:
        raise ValidationError("Порт вне диапазона 1–65535")
    if g["strategy"] not in STRATEGIES:
        raise ValidationError("Неизвестная стратегия")
    if g["fallback"] not in ("direct", "block"):
        raise ValidationError("fallback: direct или block")
    if g["routing"] not in ("geo", "all"):
        raise ValidationError("routing: geo или all")
    if g["people"] not in PEOPLE_ACCESS:
        raise ValidationError("people: none, all или selected")
    if g["people"] != "none":
        g["fallback"] = "block"     # выбранная страна не должна незаметно подменяться прямым выходом
    seen = []
    for nid in g["nodes"]:
        if nid in node_ids and nid not in seen:
            seen.append(nid)
    g["nodes"] = seen
    if g["pinned"] not in (None, "direct") and g["pinned"] not in seen:
        g["pinned"] = None
    g["direct"] = bool(g["direct"])
    g["backupFor"] = str(g["backupFor"]) if g["direct"] and g["backupFor"] else None
    g["enabled"] = bool(g["enabled"])
    g["udp"] = bool(g["udp"])
    return g


def clean_routing(data):
    r = _merge(ROUTING_DEFAULTS, data)
    for k in ("directDomains", "proxyDomains", "blockDomains", "directIPs"):
        r[k] = _as_list(r[k])
    r["blockAds"] = bool(r["blockAds"])
    return r


def clean_settings(data):
    s = _merge(SETTINGS_DEFAULTS, data)
    try:
        s["probeInterval"] = max(5, int(s["probeInterval"]))
        interval = int(s["tspuInterval"])
        s["tspuInterval"] = max(10, interval) if interval > 0 else 0  # 0 — проверка выключена
    except (TypeError, ValueError):
        raise ValidationError("Интервалы должны быть числами")
    if s["logLevel"] not in ("debug", "info", "warning", "error"):
        raise ValidationError("Неизвестный уровень журнала")
    s["dns"] = _as_list(s["dns"]) or list(SETTINGS_DEFAULTS["dns"])
    s["dnsDirect"] = _as_list(s["dnsDirect"])
    s["dnsGroup"] = str(s["dnsGroup"] or "")
    try:
        s["dnsPort"] = int(s["dnsPort"] or 0)
    except (TypeError, ValueError):
        raise ValidationError("Порт DNS должен быть числом")
    if not 0 <= s["dnsPort"] <= 65535:
        raise ValidationError("Порт DNS вне диапазона 0–65535")
    return s


class Store:
    def __init__(self, data_dir, initial_settings=None):
        self.path = os.path.join(data_dir, "state.json")
        self.state = {"nodes": [], "groups": [], "sources": [], "people": [],
                      "peopleServer": clean_people_server({}), "routing": clean_routing({}),
                      "settings": clean_settings(initial_settings or {})}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.replace(json.load(f), save=False)
        else:
            self.save()

    # --- доступ -----------------------------------------------------------
    @property
    def nodes(self):
        return self.state["nodes"]

    @property
    def groups(self):
        return self.state["groups"]

    @property
    def sources(self):
        return self.state["sources"]

    def source(self, sid):
        return next((s for s in self.sources if s["id"] == sid), None)

    def node(self, nid):
        return next((n for n in self.nodes if n["id"] == nid), None)

    def group(self, gid):
        return next((g for g in self.groups if g["id"] == gid), None)

    def snapshot(self):
        return copy.deepcopy(self.state)

    def restore(self, snap):
        self.state = snap

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    # --- целиком (импорт бэкапа) -------------------------------------------
    def replace(self, data, save=True):
        nodes, ids = [], set()
        for raw in data.get("nodes", []):
            nid = raw.get("id") or new_id("n", ids)
            nodes.append(clean_node(raw, nid))
            ids.add(nid)
        groups, gids, ports = [], set(), set()
        for raw in data.get("groups", []):
            gid = raw.get("id") or new_id("g", gids)
            g = clean_group(raw, gid, ids)
            if g["port"] in ports:
                raise ValidationError(f"Порт {g['port']} занят другой группой")
            ports.add(g["port"])
            groups.append(g)
            gids.add(gid)
        sources, sids = [], set()
        for raw in data.get("sources", []):
            sid = raw.get("id") or new_id("s", sids)
            sources.append(clean_source(raw, sid))
            sids.add(sid)
        persons, pids = [], set()
        for raw in data.get("people", []):
            pid = raw.get("id") or new_id("p", pids)
            persons.append(clean_person(raw, pid, groups))
            pids.add(pid)
        self.state = {"nodes": nodes, "groups": groups, "sources": sources, "people": persons,
                      "peopleServer": clean_people_server(data.get("peopleServer", {})),
                      "routing": clean_routing(data.get("routing", {})),
                      "settings": clean_settings(data.get("settings", {}))}
        self.issue_keys()
        if save:
            self.save()

    # --- узлы ----------------------------------------------------------------
    def add_node(self, data):
        n = clean_node(data, new_id("n", {x["id"] for x in self.nodes}))
        self.nodes.append(n)
        return n

    def update_node(self, nid, data):
        old = self.node(nid)
        if not old:
            raise KeyError(nid)
        n = clean_node({**old, **data}, nid)
        self.nodes[self.nodes.index(old)] = n
        return n

    def delete_node(self, nid):
        self.state["nodes"] = [n for n in self.nodes if n["id"] != nid]
        for g in self.groups:
            g["nodes"] = [x for x in g["nodes"] if x != nid]
            if g["pinned"] == nid:
                g["pinned"] = None

    # --- источники -------------------------------------------------------------
    def add_source(self, data):
        s = clean_source(data, new_id("s", {x["id"] for x in self.sources}))
        self.sources.append(s)
        return s

    def update_source(self, sid, data):
        old = self.source(sid)
        if not old:
            raise KeyError(sid)
        s = clean_source({**old, **data}, sid)
        self.sources[self.sources.index(old)] = s
        return s

    def delete_source(self, sid):
        """Удаляет источник вместе с его узлами."""
        for n in [n for n in self.nodes if n["source"] == sid]:
            self.delete_node(n["id"])
        self.state["sources"] = [s for s in self.sources if s["id"] != sid]

    def sync_source(self, sid, incoming, now):
        """Привести узлы источника к списку из подписки, сохранив их id и места в группах."""
        pairs, fresh, absent = self._match_source_nodes(sid, incoming)
        for old, data in pairs:
            self._update_from_source(old, data)
        added = [self.add_node(self._from_source(sid, data)) for data in fresh]
        for n in added:
            for g in self.groups:
                if g["id"] == self.source(sid)["group"] or g["autoFrom"] == _auto_from(n):
                    g["nodes"].append(n["id"])
        removed = 0
        for n in absent:
            n["missingSince"] = n["missingSince"] or int(now)
            if now - n["missingSince"] > MISSING_NODE_TTL:
                self.delete_node(n["id"])
                removed += 1
        return {"added": len(added), "removed": removed}

    @staticmethod
    def _from_source(sid, data):
        return data | {"source": sid, "sourceName": data["name"], "sourceProfile": _profile(data)}

    def add_groups_from_source(self, sid):
        """Группа на каждую страну источника; уже созданные не трогаем."""
        existing = [g["autoFrom"] for g in self.groups]
        members = {}
        for n in self.nodes:
            if n["source"] == sid and _auto_from(n) not in existing:
                members.setdefault(n["sourceProfile"], []).append(n)
        return [self.add_group({"name": profile, "port": self._free_port(), "nodes": [n["id"] for n in nodes],
                                "strategy": "leastPing", "fallback": "block", "autoFrom": _auto_from(nodes[0])})
                for profile, nodes in members.items()]

    def _match_source_nodes(self, sid, incoming):
        """→ (пары старый–новый, новые узлы, пропавшие узлы)."""
        known = [n for n in self.nodes if n["source"] == sid]
        waiting = [(data, clean_node(data, "n-new")) for data in incoming]
        pairs = []
        # Сначала тот же адрес; затем то же имя — так узел переживает смену адреса.
        for same in (lambda old, new: _endpoint(old) == _endpoint(new),
                     lambda old, new: old["sourceName"] == new["name"]):
            for item in list(waiting):
                old = next((n for n in known if same(n, item[1])), None)
                if old:
                    known.remove(old)
                    waiting.remove(item)
                    pairs.append((old, item[0]))
        return pairs, [data for data, _ in waiting], known

    def _update_from_source(self, old, data):
        kept = {k: old[k] for k in USER_NODE_FIELDS}
        if old["name"] == old["sourceName"]:        # пользователь узел не переименовывал
            kept["name"] = data["name"]
        n = clean_node(self._from_source(old["source"], data) | kept, old["id"])
        self.nodes[self.nodes.index(old)] = n

    def reorder(self, key, ids):
        items = self.state[key]
        pos = {i: k for k, i in enumerate(ids)}
        items.sort(key=lambda x: pos.get(x["id"], len(ids)))

    # --- люди ------------------------------------------------------------------
    @property
    def people(self):
        return self.state["people"]

    def person(self, pid):
        return next((p for p in self.people if p["id"] == pid), None)

    def add_person(self, data):
        p = clean_person(data | {"keys": {}, "token": ""}, new_id("p", {x["id"] for x in self.people}), self.groups)
        self.people.append(p)
        return p

    def update_person(self, pid, data):
        old = self.person(pid)
        if not old:
            raise KeyError(pid)
        p = clean_person(old | data | {"keys": old["keys"], "token": old["token"]}, pid, self.groups)
        self.people[self.people.index(old)] = p
        return p

    def delete_person(self, pid):
        self.state["people"] = [p for p in self.people if p["id"] != pid]

    def revoke_keys(self, pid):
        """Старые ссылки человека перестают работать, issue_keys выдаст новые."""
        self.person(pid).update(keys={}, token="")

    def issue_keys(self):
        """Выдать недостающие ключи. Ключ закрытой группы хранится: вернут доступ — ссылка та же."""
        for p in self.people:
            p["token"] = p["token"] or secrets.token_urlsafe(16)
            for g in people.keyed_groups(self.state, p):
                p["keys"].setdefault(g["id"], str(uuid.uuid4()))

    # --- группы --------------------------------------------------------------
    def _free_port(self):
        taken = {g["port"] for g in self.groups}
        return next(port for port in range(FIRST_GROUP_PORT, 65536) if port not in taken)

    def _check_port(self, g):
        for other in self.groups:
            if other["id"] != g["id"] and other["port"] == g["port"]:
                raise ValidationError(f"Порт {g['port']} уже занят группой «{other['name']}»")

    def add_group(self, data):
        g = clean_group(data, new_id("g", {x["id"] for x in self.groups}),
                        {n["id"] for n in self.nodes})
        self._check_port(g)
        self.groups.append(g)
        return g

    def update_group(self, gid, data):
        old = self.group(gid)
        if not old:
            raise KeyError(gid)
        g = clean_group({**old, **data}, gid, {n["id"] for n in self.nodes})
        self._check_port(g)
        self.groups[self.groups.index(old)] = g
        return old, g

    def delete_group(self, gid):
        self.state["groups"] = [g for g in self.groups if g["id"] != gid]
        for g in self.groups:
            if g["backupFor"] == gid:
                g["backupFor"] = None
        for p in self.people:
            p["overrides"].pop(gid, None)
            p["keys"].pop(gid, None)
