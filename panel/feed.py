"""Разбор содержимого подписки: ссылки, base64 или Xray JSON → узлы панели."""
import ipaddress
import json

from . import links

PROXY_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "wireguard"}

# Поля vless-outbound, которые панель умеет хранить сама. Всё остальное сохраняем целиком в raw.
_OUTBOUND = {"tag", "protocol", "settings", "streamSettings"}
_USER = {"id", "encryption", "flow", "level"}
_SECURITY = {
    "none": set(),
    "tls": {"serverName", "fingerprint", "alpn"},
    "reality": {"serverName", "fingerprint", "publicKey", "shortId", "spiderX"},
}
_TRANSPORT = {
    "tcp": set(),
    "ws": {"path", "host"},
    "httpupgrade": {"path", "host"},
    "xhttp": {"path", "host", "mode", "extra"},
    "grpc": {"serviceName"},
}


class FeedError(Exception):
    """Подписка не содержит рабочих серверов; текст можно показать пользователю."""


def parse(text):
    """→ (узлы, ошибки). Бросает FeedError, если рабочих серверов нет."""
    text = text.strip().lstrip("\ufeff")
    if text[:1] in ("[", "{"):
        try:
            nodes, errors = _parse_profiles(json.loads(text))
        except (ValueError, TypeError, AttributeError, KeyError, IndexError):
            raise FeedError("Не удалось разобрать Xray JSON")
    else:
        nodes, errors = links.parse_text(text)
    real = [n for n in nodes if not _is_placeholder(n)]
    if not real and nodes:
        raise FeedError("Сервис вместо серверов прислал сообщение: "
                        + "; ".join(n.get("name", "") for n in nodes)[:300])
    if not real:
        raise FeedError("Не найдено ни одного сервера" + (": " + "; ".join(errors)[:300] if errors else ""))
    return real, errors


def _is_placeholder(node):
    """Так сервисы передают текст вместо сервера: vless://…@0.0.0.0:1#Сообщение."""
    if node["protocol"] in ("socks", "http"):       # локальный прокси — обычный случай
        return False
    address = str(node["address"]).strip("[]")
    if address == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_unspecified or ip.is_loopback


# --- Xray JSON ------------------------------------------------------------------

def _parse_profiles(data):
    profiles = []
    errors = []
    for index, profile in enumerate(data if isinstance(data, list) else [data]):
        proxies = [o for o in profile.get("outbounds") or [] if o.get("protocol") in PROXY_PROTOCOLS]
        name = str(profile.get("remarks") or f"Профиль {index + 1}").strip()
        profiles.append((index, name, proxies))

    # Один сервер часто входит и в свою страну, и в сборный профиль: имя берём у меньшего профиля.
    owners = {}
    for index, name, proxies in sorted(profiles, key=lambda p: (len(p[2]), p[0])):
        for outbound in proxies:
            owners.setdefault(_fingerprint(outbound), (index, name, outbound))

    by_profile = {}
    for index, name, outbound in owners.values():
        by_profile.setdefault((index, name), []).append(outbound)
    nodes = []
    for (_, name), outbounds in sorted(by_profile.items()):
        for number, outbound in enumerate(outbounds, 1):
            title = f"{name} {number}" if len(outbounds) > 1 else name
            try:
                nodes.append(outbound_to_node(outbound, title) | {"sourceProfile": name})
            except ValueError as e:
                errors.append(f"{title}: {e}")
    return nodes, errors


def _fingerprint(outbound):
    return json.dumps({k: v for k, v in outbound.items() if k != "tag"}, sort_keys=True)


def outbound_to_node(outbound, name):
    stream = outbound.get("streamSettings") or {}
    if (stream.get("sockopt") or {}).get("dialerProxy") or outbound.get("proxySettings"):
        raise ValueError("цепочки серверов не поддерживаются")
    address, port, user = _endpoint(outbound)
    if not address:
        raise ValueError("нет адреса")
    node = {"name": name, "protocol": outbound["protocol"], "address": address, "port": port}
    fields = _vless_fields(outbound, stream, user)
    if fields is None:
        return node | {"raw": {k: v for k, v in outbound.items() if k != "tag"}}
    return node | fields


def _endpoint(outbound):
    settings = outbound.get("settings") or {}
    server = (settings.get("vnext") or settings.get("servers") or [settings])[0]
    address = server.get("address")
    port = server.get("port")
    if outbound["protocol"] == "wireguard":
        address, _, port = settings["peers"][0]["endpoint"].rpartition(":")
    user = (server.get("users") or [{}])[0] if "vnext" in settings else \
        {k: v for k, v in settings.items() if k not in ("address", "port")}
    return address, int(port or 0), user


def _vless_fields(outbound, stream, user):
    """Поля узла или None, если в outbound есть то, что в полях не сохранить без потерь."""
    network = {"raw": "tcp", "splithttp": "xhttp"}.get(stream.get("network"), stream.get("network") or "tcp")
    security = stream.get("security") or "none"
    if outbound["protocol"] != "vless" or network not in _TRANSPORT or security not in _SECURITY:
        return None
    transport_key, security_key = network + "Settings", security + "Settings"
    transport = _meaningful(stream.get(transport_key))
    secure = _meaningful(stream.get(security_key))
    lossless = (
        set(_meaningful(outbound)) <= _OUTBOUND
        and set(_meaningful(user)) <= _USER
        and set(_meaningful(stream)) <= {"network", "security", transport_key, security_key}
        and set(transport) <= _TRANSPORT[network]
        and set(secure) <= _SECURITY[security]
    )
    if not lossless:
        return None
    return {
        "uuid": user["id"], "flow": user.get("flow") or "", "encryption": user.get("encryption") or "none",
        "network": network, "security": security,
        "sni": secure.get("serverName", ""), "fingerprint": secure.get("fingerprint", ""),
        "alpn": ",".join(secure.get("alpn", [])), "publicKey": secure.get("publicKey", ""),
        "shortId": secure.get("shortId", ""), "spiderX": secure.get("spiderX", ""),
        "path": transport.get("path", ""), "host": transport.get("host", ""),
        "mode": transport.get("mode", ""), "extra": transport.get("extra"),
        "serviceName": transport.get("serviceName", ""),
    }


def _meaningful(settings):
    """Без пустых и выключенных параметров: на поведение xray они не влияют."""
    return {k: v for k, v in (settings or {}).items() if v not in (None, "", False, [], {}, 0)}
