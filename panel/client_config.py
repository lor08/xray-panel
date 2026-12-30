"""Полные конфиги xray для приложений: ссылкой vless:// нельзя передать запасной путь.

«Авто + БС»: приложение само проверяет этот сервер и, если он не отвечает (мобильный интернет пускает только
на разрешённые адреса), идёт на запасные серверы напрямую. Решать должен телефон: до сервера он тогда не достучится.
"""
from . import people
from .xraygen import node_outbound

# Приложения, которые принимают в подписке список полных конфигов. Остальным отдаём обычные ссылки.
SUPPORTED_APPS = ("happ/", "v2rayng/", "v2rayn/")
SOCKS_PORT, HTTP_PORT = 10808, 10809    # эти порты приложения ждут от готового конфига
# Каждый запасной сервер телефон регулярно проверяет: больше серверов — больше соединений и расход батареи.
BACKUP_LIMIT = 3
# Одна проверка на решение: с двумя (или раз в 30 с) переход занимает до минуты и дольше. Случайная потеря уведёт на запасной
# сервер лишь до следующей проверки, открытые соединения при этом не рвутся.
PROBE = {"destination": "https://www.gstatic.com/generate_204", "interval": "20s", "sampling": 1, "timeout": "5s"}

OWN, RESERVE = "own", "reserve-"
LOCAL_IPS = ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
             "224.0.0.0/4", "fc00::/7", "fe80::/10"]
SECURE_DNS, RUSSIAN_DNS = "https://1.1.1.1/dns-query", "77.88.8.8"
# С запасными серверами российские сайты идут мимо VPN: они и так открыты, а трафик там ограничен.
# Списком, а не geosite: базы в приложениях разные.
RUSSIAN_DOMAINS = ["domain:" + d for d in (
    "ru", "su", "xn--p1ai", "xn--p1acf", "moscow", "tatar", "vk.com", "vk.me", "userapi.com", "vkuser.net", "vkuservideo.net",
    "vkuseraudio.net", "vk-cdn.net", "mycdn.me", "yandex.net", "yandex.com", "yastatic.net", "yandexcloud.net",
    "turbopages.org", "sberbank.com", "tbank.com", "vtb.com", "alfabank.com", "ozon.com", "ozonusercontent.com",
    "wbstatic.net", "wbcontent.net", "avito.st", "2gis.com", "tildacdn.com", "boosty.to")]


def supports(user_agent):
    return user_agent.lower().startswith(SUPPORTED_APPS)


def needed(state, person):
    """Полные конфиги отдаём только тем, у кого есть запасной путь: обычные ссылки проще и понятнее приложениям."""
    return bool(people.backups(state, person))


def build(state, person, is_alive, nested=False):
    """→ список конфигов: свои страны, «страна + запасной путь», запасные серверы для ручного выбора.

    nested — старый вид настроек (vnext): его ждёт ядро в Happ.
    """
    backups = people.backups(state, person)
    configs = []
    for group in people.accessible_groups(state, person):
        if group["direct"]:
            reserve = _reserve(state, group, is_alive)
            if reserve:
                configs.append(_config(group["name"], reserve=reserve))
            continue
        own = people.own_outbound(state, person, group) | {"tag": OWN}
        configs.append(_config(group["name"], own=own))
        for backup in backups.get(group["id"], []):
            reserve = _reserve(state, backup, is_alive)
            if reserve:
                configs.append(_config(people.backup_name(group, backup), own=own, reserve=reserve))
    if nested:
        for config in configs:
            config["outbounds"] = [_nested(o) for o in config["outbounds"]]
    return configs


def _reserve(state, group, is_alive):
    nodes = people.direct_nodes(state, group)
    nodes.sort(key=lambda n: not is_alive(n["id"]))     # порядок группы сохраняется, молчащие — в конец
    # «.» в конце тега: селектор ищет по началу, и «reserve-1» совпал бы с «reserve-10».
    return [node_outbound(n) | {"tag": f"{RESERVE}{i}."} for i, n in enumerate(nodes[:BACKUP_LIMIT])]


def _config(name, own=None, reserve=()):
    rules = [{"ip": [RUSSIAN_DNS], "outboundTag": "direct"}, {"port": "53", "outboundTag": "dns"},
             {"ip": LOCAL_IPS, "outboundTag": "direct"}]
    servers = [SECURE_DNS]
    if reserve:
        servers.insert(0, {"address": RUSSIAN_DNS, "domains": RUSSIAN_DOMAINS, "skipFallback": True})
        rules.append({"domain": RUSSIAN_DOMAINS, "outboundTag": "direct"})
        # QUIC серверы за CDN пропускают плохо; без него браузер сам берёт обычное соединение.
        rules.append({"network": "udp", "port": "443", "outboundTag": "block"})
    config = {
        "remarks": name, "log": {"loglevel": "warning"},
        "dns": {"servers": servers, "queryStrategy": "UseIPv4"},
        "inbounds": [_inbound("socks", SOCKS_PORT, {"udp": True, "auth": "noauth"}), _inbound("http", HTTP_PORT, {})],
        "outbounds": [*([own] if own else []), *reserve, {"tag": "direct", "protocol": "freedom"},
                      {"tag": "block", "protocol": "blackhole"}, {"tag": "dns", "protocol": "dns"}],
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    if reserve:
        _try_in_order(config, [o["tag"] for o in ([own] if own else []) + reserve])
    else:
        rules.append({"network": "tcp,udp", "outboundTag": OWN})
    return config


def _try_in_order(config, tags):
    """Трафик идёт в первый ответивший выход по порядку: самый быстрый запасной сервер не обязательно надёжный.

    Балансировщик умеет запасной выход, но только один, поэтому каждый следующий подключён через loopback.
    """
    rules, balancers = config["routing"]["rules"], []
    for i, tag in enumerate(tags):
        following = f"next-{i + 1}"
        last = i == len(tags) - 1
        balancers.append({"tag": f"try-{i}", "selector": [tag], "strategy": {"type": "leastPing"},
                          "fallbackTag": tags[0] if last else following})
        if not last:
            config["outbounds"].append({"tag": following, "protocol": "loopback", "settings": {"inboundTag": following}})
            rules.insert(i, {"inboundTag": [following], "balancerTag": f"try-{i + 1}"})
    rules.append({"network": "tcp,udp", "balancerTag": "try-0"})
    config["routing"]["balancers"] = balancers
    config["burstObservatory"] = {"subjectSelector": tags, "pingConfig": PROBE}


def _inbound(protocol, port, settings):
    return {"tag": protocol, "listen": "127.0.0.1", "port": port, "protocol": protocol, "settings": settings,
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": True}}


def _nested(outbound):
    """Плоские настройки сервера → vnext/servers."""
    protocol, settings = outbound["protocol"], dict(outbound.get("settings") or {})
    if protocol not in ("vless", "vmess", "trojan", "shadowsocks"):
        return outbound
    server = {"address": settings.pop("address"), "port": settings.pop("port")}
    nested = {"vnext": [server | {"users": [settings]}]} if protocol in ("vless", "vmess") else {"servers": [server | settings]}
    return outbound | {"settings": nested}
