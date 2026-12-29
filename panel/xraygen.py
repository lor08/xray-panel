"""Генерация config.json для xray-core из состояния панели.

Теги: outbound узла = id узла (n…), inbound группы = id группы (g…),
балансировщик группы = b-<gid>, тестовый inbound узла = t-<nid> (127.0.0.1, http).
"""

from . import people

API_PORT = 10085
METRICS_PORT = 10086
TEST_PORT_BASE = 20100
LOOPBACK = "127.0.0.1"
DNS_TAG = "dns-int"  # запросы встроенного DNS
DNS_IN = "dns-in"  # DNS-сервер для локальной сети


def _split(s):
    return [x.strip() for x in str(s or "").split(",") if x.strip()]


def _flat_settings(settings):
    """vnext/servers → плоский вид: xray 26.12 вложенный формат больше не принимает."""
    for key in ("vnext", "servers"):
        if not settings.get(key):
            continue
        server = dict(settings[key][0])
        user = (server.pop("users", None) or [{}])[0]
        rest = {k: v for k, v in settings.items() if k != key}
        return rest | server | user
    return settings


def node_outbound(n):
    if n.get("raw"):
        return n["raw"] | {"tag": n["id"], "settings": _flat_settings(n["raw"].get("settings") or {})}
    p = n["protocol"]
    settings = {"address": n["address"], "port": n["port"]}
    if p == "vless":
        settings |= {"id": n["uuid"], "encryption": n["encryption"] or "none"}
        if n["flow"]:
            settings["flow"] = n["flow"]
    elif p == "vmess":
        settings |= {"id": n["uuid"], "alterId": n["alterId"],
                     "security": n["encryption"] if n["encryption"] not in ("", "none") else "auto"}
    elif p == "trojan":
        settings["password"] = n["password"]
    elif p == "shadowsocks":
        settings |= {"method": n["method"] or "aes-128-gcm", "password": n["password"]}
    elif n["username"]:  # socks / http
        settings |= {"user": n["username"], "pass": n["password"]}

    ob = {"tag": n["id"], "protocol": p, "settings": settings}
    if p in ("socks", "http") and n["security"] == "none" and n["network"] == "tcp":
        return ob

    st = {"network": n["network"], "security": n["security"]}
    if n["security"] == "tls":
        tls = {"serverName": n["sni"] or n["host"] or n["address"]}
        if n["fingerprint"]:
            tls["fingerprint"] = n["fingerprint"]
        if _split(n["alpn"]):
            tls["alpn"] = _split(n["alpn"])
        if n["allowInsecure"]:
            tls["allowInsecure"] = True
        st["tlsSettings"] = tls
    elif n["security"] == "reality":
        st["realitySettings"] = {
            "serverName": n["sni"], "fingerprint": n["fingerprint"] or "chrome",
            "publicKey": n["publicKey"], "shortId": n["shortId"], "spiderX": n["spiderX"] or "",
        }
    net = n["network"]
    if net == "ws":
        st["wsSettings"] = {"path": n["path"] or "/", "host": n["host"]}
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": n["path"] or "/", "host": n["host"]}
    elif net == "xhttp":
        xs = {"path": n["path"] or "/", "host": n["host"]}
        if n["mode"]:
            xs["mode"] = n["mode"]
        if n["extra"]:
            xs["extra"] = n["extra"]
        st["xhttpSettings"] = xs
    elif net == "grpc":
        st["grpcSettings"] = {"serviceName": n["serviceName"]}
    ob["streamSettings"] = st
    return ob


def _inbound(tag, listen, port, udp, username="", password="", protocol="socks"):
    settings = {"udp": udp} if protocol == "socks" else {}
    if username:
        settings["auth"] = "password"
        settings["accounts"] = [{"user": username, "pass": password}]
    elif protocol == "socks":
        settings["auth"] = "noauth"
    return {
        "tag": tag, "listen": listen, "port": port, "protocol": protocol, "settings": settings,
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
    }


def _domains(items):
    """Строки пользователя → матчеры xray (голый домен = domain:)."""
    out = []
    for d in items:
        if ":" in d or d.startswith("regexp"):
            out.append(d)
        else:
            out.append("domain:" + d.lstrip("."))
    return out


def _dns_host(server):
    """Адрес DNS-сервера xray (8.8.8.8, tcp://1.1.1.1:53, https://dns.google/dns-query) → хост."""
    host = server.split("://", 1)[-1].split("/", 1)[0]
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _dns_rule(servers, target):
    """Правило для запросов встроенного DNS (inbound dns-int) к указанным серверам."""
    ips, domains = [], []
    for srv in servers:
        host = _dns_host(srv)
        if host.replace(".", "").isdigit() or ":" in host:
            ips.append(host)
        else:
            domains.append("full:" + host)
    out = []
    if ips:
        out.append({"inboundTag": [DNS_TAG], "ip": ips, **target})
    if domains:
        out.append({"inboundTag": [DNS_TAG], "domain": domains, **target})
    return out


def _traffic_of(groups, with_people):
    """Условия «трафик этих групп»: их порты и, отдельно, ключи людей."""
    if not groups:
        return []
    sources = [{"inboundTag": [g["id"] for g in groups]}]
    shared = [g for g in groups if people.is_shared(g)]
    if with_people and shared:
        sources.append({"inboundTag": [people.INBOUND_TAG], "user": [people.group_users(g) for g in shared]})
    return sources


def nodes_only(nodes):
    """Минимальный конфиг, чтобы проверить сами узлы через `xray -test`."""
    return {"outbounds": [node_outbound(n) for n in nodes]}


def _direct_outbound(server_mode):
    settings = {}
    if server_mode:
        # Правил маршрутизации мало: чужой домен может указывать на 127.0.0.1.
        # firewall проверяет IP, к которому xray подключается на самом деле.
        settings["firewall"] = [{"action": "block", "ip": ["geoip:private"]}]
    return {"tag": "direct", "protocol": "freedom", "settings": settings,
            "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}}


def build(state, server_mode=False):
    """Возвращает (config, meta). meta.test_ports: {nid: port}.

    server_mode: панель стоит на публичном сервере — служебные порты только на 127.0.0.1,
    а локальные адреса сервера недоступны через прокси.
    """
    settings, routing = state["settings"], state["routing"]
    nodes = [n for n in state["nodes"] if n["enabled"]]
    alive_ids = {n["id"] for n in nodes}
    groups = [g for g in state["groups"] if g["enabled"]]
    with_people = server_mode and state["peopleServer"]["enabled"]

    inbounds, rules, balancers = [], [], []
    test_ports = {}
    rules.append({"inboundTag": ["api"], "outboundTag": "api"})

    for i, n in enumerate(state["nodes"]):
        if n["id"] not in alive_ids:
            continue
        port = TEST_PORT_BASE + i
        test_ports[n["id"]] = port
        inbounds.append({"tag": "t-" + n["id"], "listen": "127.0.0.1", "port": port,
                         "protocol": "http", "settings": {}})
        rules.append({"inboundTag": ["t-" + n["id"]], "outboundTag": n["id"]})

    targets = {}  # gid -> {"balancerTag": ...} | {"outboundTag": ...}
    for g in groups:
        listen = LOOPBACK if server_mode else g["listen"]
        inbounds.append(_inbound(g["id"], listen, g["port"], g["udp"], g["username"], g["password"]))
        members = [nid for nid in g["nodes"] if nid in alive_ids]
        if members:
            strategy = {"type": "leastPing"} if g["strategy"] == "leastPing" else {"type": "random"}
            balancers.append({"tag": "b-" + g["id"], "selector": members, "strategy": strategy,
                              "fallbackTag": g["fallback"]})
            targets[g["id"]] = {"balancerTag": "b-" + g["id"]}
        else:
            targets[g["id"]] = {"outboundTag": g["fallback"]}

    # DNS: локальный сервер → встроенный DNS; его запросы — российские напрямую, остальные через группу
    dns_servers = list(settings["dns"])
    if settings["dnsDirect"]:
        dns_servers = [{"address": a, "domains": ["geosite:category-ru"], "skipFallback": True}
                       for a in settings["dnsDirect"]] + dns_servers
        rules.extend(_dns_rule(settings["dnsDirect"], {"outboundTag": "direct"}))
    rules.extend(_dns_rule(settings["dns"], targets.get(settings["dnsGroup"], {"outboundTag": "direct"})))
    if settings["dnsPort"]:
        inbounds.append({"tag": DNS_IN, "listen": LOOPBACK if server_mode else "0.0.0.0", "port": settings["dnsPort"],
                         "protocol": "dokodemo-door",
                         "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp,udp"}})
        rules.insert(1, {"inboundTag": [DNS_IN], "outboundTag": "dns-out"})

    if server_mode:
        rules.append({"ip": ["geoip:private"], "outboundTag": "block"})

    # глобальные списки — выше гео-правил
    block = _domains(routing["blockDomains"])
    if routing["blockAds"]:
        block.append("geosite:category-ads-all")
    if block:
        rules.append({"domain": block, "outboundTag": "block"})
    if routing["directDomains"]:
        rules.append({"domain": _domains(routing["directDomains"]), "outboundTag": "direct"})
    if routing["directIPs"]:
        rules.append({"ip": routing["directIPs"], "outboundTag": "direct"})
    if not server_mode:
        rules.append({"ip": ["geoip:private"], "outboundTag": "direct"})
    if routing["proxyDomains"]:
        for g in groups:
            for source in _traffic_of([g], with_people):
                rules.append({**source, "domain": _domains(routing["proxyDomains"]), **targets[g["id"]]})

    for source in _traffic_of([g for g in groups if g["routing"] == "geo"], with_people):
        rules.append({**source, "domain": ["geosite:category-ru"], "outboundTag": "direct"})
        rules.append({**source, "ip": ["geoip:ru"], "outboundTag": "direct"})
    for g in groups:
        for source in _traffic_of([g], with_people):
            rules.append({**source, **targets[g["id"]]})
    if with_people:     # ключ без маршрута не должен попасть в выход по умолчанию
        inbounds.append(people.inbound(state))
        rules.append({"inboundTag": [people.INBOUND_TAG], "outboundTag": "block"})

    inbounds.insert(0, {"tag": "api", "listen": "127.0.0.1", "port": API_PORT,
                        "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}})

    config = {
        "log": {"loglevel": settings["logLevel"], "access": "", "dnsLog": False},
        "api": {"tag": "api", "services": ["HandlerService", "RoutingService", "StatsService", "LoggerService"]},
        "metrics": {"tag": "metrics", "listen": f"127.0.0.1:{METRICS_PORT}"},
        "stats": {},
        "policy": {
            "levels": {"0": {"handshake": 8, "connIdle": 300,
                             "statsUserUplink": True, "statsUserDownlink": True}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True,
                       "statsOutboundUplink": True, "statsOutboundDownlink": True},
        },
        "dns": {"servers": dns_servers, "queryStrategy": "UseIPv4", "tag": DNS_TAG},
        "inbounds": inbounds,
        "outbounds": [_direct_outbound(server_mode),
                      {"tag": "block", "protocol": "blackhole"},
                      {"tag": "dns-out", "protocol": "dns", "settings": {"nonIPQuery": "skip"}}]
                     + [node_outbound(n) for n in nodes],
        "routing": {"domainStrategy": "IPIfNonMatch", "balancers": balancers, "rules": rules},
    }
    if nodes:
        config["observatory"] = {
            "subjectSelector": sorted(alive_ids),
            "probeURL": settings["probeURL"],
            "probeInterval": f"{settings['probeInterval']}s",
            "enableConcurrency": True,
        }
    return config, {"test_ports": test_ports}
