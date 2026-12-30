"""Ядро панели: применение конфига, мониторинг, приоритеты, трафик, события, ТСПУ."""
import asyncio
import collections
import json
import os
import secrets
import socket
import time
from urllib.parse import urlsplit

import httpx

from . import feed, people, xraygen
from .apps import Apps
from .health import Health
from .host import Host
from .sources import Sources
from .store import Store, ValidationError, clean_people_server
from .xray import Xray

HOST_SAMPLE = 5       # как часто снимать состояние сервера, с
SAMPLE = 5            # шаг истории трафика, с
HISTORY = 720         # точек истории (1 час)
# В этой версии проверено правило firewall, которое закрывает локальные адреса сервера.
SERVER_MODE_MIN_XRAY = (26, 12, 22)
CHEBURCHECK = "https://cheburcheck.ru/api/v1/check"


class ApplyError(Exception):
    def __init__(self, message, detail=""):
        super().__init__(message)
        self.detail = detail


class Panel:
    def __init__(self, data_dir, xray_bin, asset_dir, server_mode=False):
        self.server_mode = server_mode
        self.data_dir = data_dir
        self.asset_dir = asset_dir
        # Публичный сервер по умолчанию не рассылает адреса узлов сторонним сервисам.
        self.store = Store(data_dir, {"tspuInterval": 0} if server_mode else None)
        self.xray = Xray(xray_bin, data_dir, asset_dir, self.event)
        self.xray.line_listeners.append(self._on_line)
        self.lock = asyncio.Lock()
        self.events = collections.deque(maxlen=300)
        self.meta = {"test_ports": {}}
        self.running_config = None    # с каким конфигом запущен xray
        # мониторинг
        self.health = Health(self)
        self.host = Host(data_dir)
        self._host_ts = 0
        self.node_rates = {}          # tag -> (up/s, down/s)
        self.group_rates = {}
        self.group_usage = {}         # gid -> (отправлено, получено) за последний замер
        self.total_rate = (0, 0)
        self._prev_stats = None
        self._prev_ts = 0
        self.overrides = {}           # gid -> применённое переопределение балансировщика
        self.active = {}              # gid -> tag | None
        self.prev_alive = {}
        self.delay_hist = collections.defaultdict(lambda: collections.deque(maxlen=48))  # tag -> задержки проверок
        self._last_try = {}
        # трафик
        self.hist_total = collections.deque(maxlen=HISTORY)
        self.hist_nodes = collections.defaultdict(lambda: collections.deque(maxlen=HISTORY))
        self._acc = collections.defaultdict(lambda: [0, 0])   # байты за текущий шаг истории
        self._acc_total = [0, 0]
        self._acc_ts = time.time()
        self.totals = collections.defaultdict(lambda: {"up": 0, "down": 0})
        self.days = self.load_json("traffic.json", {})
        self.people_traffic = self.load_json("people.json", {"days": {}, "lastSeen": {}})
        self.people_rates = {}        # id человека -> (up/s, down/s)
        # подключения
        self.recent = collections.deque(maxlen=200)
        self.clients = {}
        self.domains = {}
        # ТСПУ
        self.tspu = self.load_json("tspu.json", {})
        self.sources = Sources(self)
        self.apps = Apps(self)

    # --- служебное -----------------------------------------------------------
    def load_json(self, name, default):
        try:
            with open(os.path.join(self.data_dir, name), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def save_json(self, name, data):
        path = os.path.join(self.data_dir, name)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(path + ".tmp", path)

    def event(self, level, text):
        self.events.appendleft({"ts": time.time(), "level": level, "text": text})

    def tag_name(self, tag):
        if tag in ("direct", "block"):
            return {"direct": "напрямую", "block": "блокировка"}[tag]
        n = self.store.node(tag)
        return n["name"] if n else tag

    # --- применение ----------------------------------------------------------
    async def start(self):
        await self.xray.detect_version()
        self._require_safe_xray()
        config, self.meta = self._build()
        ok, out = await self.xray.test_config(config)
        if not ok:
            self.event("error", "Сохранённый конфиг не прошёл проверку xray: " + out[-300:])
        self.xray.write_config(config)
        await self.xray.start()
        self.running_config = config
        self.event("info", f"Панель запущена, xray {self.xray.version}")
        asyncio.create_task(self._monitor_loop())
        asyncio.create_task(self._tspu_loop())
        asyncio.create_task(self._host_loop())
        asyncio.create_task(self._persist_loop())
        asyncio.create_task(self.sources.loop())
        if self.server_mode:
            asyncio.create_task(self.apps.loop())

    def _build(self):
        return xraygen.build(self.store.state, self.server_mode)

    def _require_safe_xray(self):
        """Старый xray молча пропустил бы правило firewall и открыл локальные порты сервера."""
        if not self.server_mode:
            return
        version = tuple(int(x) for x in self.xray.version.split(".") if x.isdigit())
        if version < SERVER_MODE_MIN_XRAY:
            need = ".".join(map(str, SERVER_MODE_MIN_XRAY))
            raise RuntimeError(f"Для режима сервера нужен xray {need} или новее, найден: {self.xray.version}")

    async def apply(self, mutate, restart=None):
        """Изменить состояние, проверить конфиг xray, сохранить и применить.

        restart: None — перезапустить xray, только если его конфиг изменился; True/False — явно.
        При ошибке состояние откатывается и бросается ApplyError.
        """
        async with self.lock:
            snap = self.store.snapshot()
            try:
                result = mutate()
                self.store.issue_keys()
                config, meta = self._build()
                ok, out = await self.xray.test_config(config)
                if not ok:
                    raise ApplyError("xray отклонил конфигурацию", out)
            except (ValidationError, ApplyError, KeyError) as e:
                self.store.restore(snap)
                if isinstance(e, KeyError):
                    raise ApplyError("Объект не найден")
                if isinstance(e, ValidationError):
                    raise ApplyError(str(e))
                raise
            self.store.save()
            self.meta = meta
            self.xray.write_config(config)
            if restart is None:
                restart = config != self.running_config and not await self._update_people(config)
            if restart:
                await self.xray.restart()
                self.running_config = config
                self.overrides.clear()
                self._prev_stats = None
            await self._apply_overrides()
            return result

    async def _update_people(self, config):
        """Если изменились только люди, обновить их в работающем xray, не обрывая остальных."""
        if not self.xray.running or _without_clients(config) != _without_clients(self.running_config):
            return False
        old, new = _clients(self.running_config), _clients(config)
        gone = [email for email, client in old.items() if new.get(email) != client]
        fresh = [client for email, client in new.items() if old.get(email) != client]
        if gone and not await self.xray.remove_users(people.INBOUND_TAG, gone):
            return False
        if fresh:
            inbound = _people_inbound(config)
            fresh_only = inbound | {"settings": inbound["settings"] | {"clients": fresh}}
            if not await self.xray.add_users(fresh_only):
                return False
        self.running_config = config
        return True

    async def set_people_server(self, data):
        if data.get("enabled") and not self.server_mode:
            raise ApplyError("Вход для людей работает только в режиме публичного сервера (server_mode)")
        current = self.store.state["peopleServer"]
        keys = {k: current[k] for k in ("privateKey", "publicKey", "shortId")}
        if not keys["privateKey"]:
            keys["privateKey"], keys["publicKey"] = await self.xray.new_reality_keys()
            keys["shortId"] = secrets.token_hex(8)

        def mutate():
            self.store.state["peopleServer"] = clean_people_server(current | data | keys)
        await self.apply(mutate)
        self.host.forget_certificates()
        return self.store.state["peopleServer"]

    async def stop(self):
        self.health.stop()
        await self.xray.stop()
        self._save_traffic()

    async def restart_xray(self):
        async with self.lock:
            await self.xray.restart()
            self.overrides.clear()
            self._prev_stats = None
            await self._apply_overrides()
        self.event("info", "xray перезапущен вручную")

    # --- приоритеты / закрепление ----------------------------------------------
    def _decide(self, g):
        """Куда должен идти трафик группы: (override_target|None, active_tag|None)."""
        members = [nid for nid in g["nodes"] if (self.store.node(nid) or {}).get("enabled")]
        if not members:
            return None, g["fallback"]
        if g["pinned"]:
            return g["pinned"], g["pinned"]
        if g["strategy"] == "priority":
            for nid in members:
                if self.health.alive(nid) is not False:     # жив или ещё не проверен
                    return nid, nid
            return g["fallback"], g["fallback"]
        if g["strategy"] == "leastPing":
            target = self.health.fastest(members, self.active.get(g["id"])) or g["fallback"]
            return target, target
        if not any(self.health.alive(nid) for nid in members):
            return None, g["fallback"]
        return None, None   # random — конкретный узел не определён

    async def _apply_overrides(self):
        if not self.xray.running:
            return
        for g in self.store.groups:
            if not g["enabled"]:
                continue
            target, active = self._decide(g)
            old_active = self.active.get(g["id"], "-")
            self.active[g["id"]] = active
            if old_active not in ("-", active) and active is not None:
                level = "info" if g["nodes"] and active == g["nodes"][0] else "warn"
                self.event(level, f"{g['name']}: {self.tag_name(old_active) if old_active else '—'} → {self.tag_name(active)}")
            has_balancer = any(nid for nid in g["nodes"] if (self.store.node(nid) or {}).get("enabled"))
            if not has_balancer or self.overrides.get(g["id"], "-") == target:
                continue
            ok, out = await self.xray.override("b-" + g["id"], target)
            if ok:
                self.overrides[g["id"]] = target
            elif self.xray.running and time.time() - self.xray.started_at > 5:
                self.event("error", f"{g['name']}: не удалось переключить балансировщик: {out.strip()[:200]}")

    async def pin(self, gid, node):
        g = self.store.group(gid)
        if not g:
            raise ApplyError("Группа не найдена")
        if node not in (None, "direct", "block") and node not in g["nodes"]:
            raise ApplyError("Узел не входит в группу")
        async with self.lock:
            g["pinned"] = node
            self.store.save()
            await self._apply_overrides()
        self.event("info", f"{g['name']}: " + (f"закреплён «{self.tag_name(node)}»" if node else "автоматический выбор"))

    # --- мониторинг ----------------------------------------------------------
    async def _monitor_loop(self):
        while True:
            try:
                await self._tick()
            except Exception as e:                       # не роняем цикл
                if self.xray.running and time.time() - self.xray.started_at > 10:
                    self.event("warn", f"мониторинг: {e}")
            await asyncio.sleep(2)

    async def _tick(self):
        if not self.xray.running:
            return
        obs, stats = await asyncio.to_thread(self.xray.metrics)
        now = time.time()
        self.health.observe(obs)
        self._account(stats, now)
        self.health.schedule(self.group_usage, self.node_rates, now)
        self._note_checks()
        await self._apply_overrides()

    def _note_checks(self):
        """Новые результаты проверок — в события и историю задержек."""
        for tag, result in self.health.results.items():
            if result.ts == self._last_try.get(tag):
                continue
            self._last_try[tag] = result.ts
            self.delay_hist[tag].append(result.delay)
            prev, self.prev_alive[tag] = self.prev_alive.get(tag), result.alive
            if prev in (None, result.alive) or not self.store.node(tag):
                continue
            if result.alive:
                self.event("info", f"узел «{self.tag_name(tag)}» снова доступен ({result.delay} мс)")
            else:
                reason = result.error.split(">")[-1].strip()[:160]
                self.event("error", f"узел «{self.tag_name(tag)}» недоступен: {reason}")

    async def _host_loop(self):
        while True:
            try:
                server = self.store.state["peopleServer"]
                port = server["port"] if server["enabled"] and self.server_mode else 0
                await asyncio.to_thread(self.host.sample, port)
                if port:
                    names = {server["serverName"], urlsplit(server["subscriptionUrl"]).hostname}
                    await self.host.check_certificates(server["target"], sorted(n for n in names if n))
            except Exception as e:                       # не роняем цикл
                self.event("warn", f"состояние сервера: {e}")
            await asyncio.sleep(HOST_SAMPLE)

    def _account(self, stats, now):
        cur = {"outbound": {k: (v.get("uplink", 0), v.get("downlink", 0)) for k, v in stats.get("outbound", {}).items()},
               "inbound": {k: (v.get("uplink", 0), v.get("downlink", 0)) for k, v in stats.get("inbound", {}).items()},
               "user": {k: (v.get("uplink", 0), v.get("downlink", 0)) for k, v in stats.get("user", {}).items()}}
        prev, dt = self._prev_stats, now - self._prev_ts
        self.group_usage = {}
        self._prev_stats, self._prev_ts = cur, now
        if prev is None or dt <= 0:
            return
        today = time.strftime("%Y-%m-%d")
        day = self.days.setdefault(today, {})
        tot_up = tot_down = 0
        rates = {}
        for tag, (u, d) in cur["outbound"].items():
            pu, pd = prev["outbound"].get(tag, (0, 0))
            du, dd = max(0, u - pu), max(0, d - pd)
            rates[tag] = (du / dt, dd / dt)
            if tag in ("block", "api") or tag.startswith("t-"):
                continue
            tot_up += du
            tot_down += dd
            if du or dd:
                self.totals[tag]["up"] += du
                self.totals[tag]["down"] += dd
                rec = day.setdefault(tag, {"up": 0, "down": 0})
                rec["up"] += du
                rec["down"] += dd
                self._acc[tag][0] += du
                self._acc[tag][1] += dd
        self.node_rates = rates
        self.group_rates = {}
        for tag, (u, d) in cur["inbound"].items():
            pu, pd = prev["inbound"].get(tag, (0, 0))
            self.group_rates[tag] = (max(0, u - pu) / dt, max(0, d - pd) / dt)
        self._account_people(cur["user"], prev["user"], today, now, dt)
        self.group_usage = {g["id"]: self.group_rates.get(g["id"], (0, 0)) for g in self.store.groups}
        self.total_rate = (tot_up / dt, tot_down / dt)
        self._acc_total[0] += tot_up
        self._acc_total[1] += tot_down
        span = now - self._acc_ts
        if span >= SAMPLE:
            ts = int(now)
            self.hist_total.append([ts, round(self._acc_total[0] / span), round(self._acc_total[1] / span)])
            keys = set(self.hist_nodes) | set(self._acc)
            for tag in keys:
                u, d = self._acc.get(tag, (0, 0))
                self.hist_nodes[tag].append([ts, round(u / span), round(d / span)])
            self._acc.clear()
            self._acc_total = [0, 0]
            self._acc_ts = now

    def _account_people(self, current, previous, today, now, dt):
        self.people_rates = {}
        for email, (up, down) in current.items():
            old_up, old_down = previous.get(email, (0, 0))
            used_up, used_down = max(0, up - old_up), max(0, down - old_down)
            if not used_up and not used_down:
                continue
            pid, gid = people.split_email(email)
            record = self.people_traffic["days"].setdefault(today, {}).setdefault(email, {"up": 0, "down": 0})
            record["up"] += used_up
            record["down"] += used_down
            self.people_traffic["lastSeen"][pid] = int(now)
            for rates, key in ((self.people_rates, pid), (self.group_rates, gid)):
                rate_up, rate_down = rates.get(key, (0, 0))
                rates[key] = (rate_up + used_up / dt, rate_down + used_down / dt)

    async def _persist_loop(self):
        while True:
            await asyncio.sleep(60)
            self._save_traffic()

    def _save_traffic(self):
        self.days = _last_month(self.days)
        self.people_traffic["days"] = _last_month(self.people_traffic["days"])
        self.save_json("traffic.json", self.days)
        self.save_json("people.json", self.people_traffic)

    def _people_status(self):
        """Трафик за последние 31 день, скорость и последняя активность каждого человека."""
        status = {}
        for p in self.store.people:
            up, down = self.people_rates.get(p["id"], (0, 0))
            status[p["id"]] = {"lastSeen": self.people_traffic["lastSeen"].get(p["id"]),
                               "upRate": round(up), "downRate": round(down), "up": 0, "down": 0, "groups": {}}
        for day in self.people_traffic["days"].values():
            for email, used in day.items():
                pid, gid = people.split_email(email)
                if pid not in status:
                    continue
                group = status[pid]["groups"].setdefault(gid, {"up": 0, "down": 0})
                for total in (status[pid], group):
                    total["up"] += used["up"]
                    total["down"] += used["down"]
        return status

    # --- журнал подключений --------------------------------------------------
    def _on_line(self, item, acc):
        if not acc:
            return
        inb = acc.group("inb")
        if inb in ("api",) or inb.startswith("t-"):
            return
        dest = acc.group("dest")
        host = dest.rsplit(":", 1)[0]
        out = acc.group("out")
        g = self.store.group(inb)
        rec = {"ts": item["ts"], "src": acc.group("src").strip("[]"), "dest": dest,
               "net": acc.group("net"), "inbound": g["name"] if g else inb,
               "route": self.tag_name(out) if acc.group("verdict") == "accepted" else "отклонено",
               "routeTag": out}
        self.recent.appendleft(rec)
        c = self.clients.setdefault(rec["src"], {"ip": rec["src"], "count": 0, "lastSeen": 0})
        c["count"] += 1
        c["lastSeen"] = item["ts"]
        d = self.domains.setdefault(host, {"domain": host, "count": 0, "route": "", "lastSeen": 0})
        d["count"] += 1
        d["route"] = rec["route"]
        d["lastSeen"] = item["ts"]
        if len(self.domains) > 3000:
            for k in sorted(self.domains, key=lambda k: self.domains[k]["lastSeen"])[:1000]:
                del self.domains[k]

    def connections(self):
        return {
            "recent": list(self.recent),
            "clients": sorted(self.clients.values(), key=lambda c: -c["lastSeen"])[:100],
            "domains": sorted(self.domains.values(), key=lambda d: -d["count"])[:100],
        }

    # --- статус --------------------------------------------------------------
    def status(self):
        x = self.xray
        groups = []
        for g in self.store.groups:
            active = self.active.get(g["id"]) if g["enabled"] else None
            members = [nid for nid in g["nodes"] if (self.store.node(nid) or {}).get("enabled")]
            if not g["enabled"]:
                state = "disabled"
            elif not x.running:
                state = "down"
            elif active == "block" or (active is None and g["strategy"] != "random"):
                state = "down"
            elif active == "direct":
                state = "down" if g["fallback"] == "block" else "degraded"
            elif g["strategy"] == "priority" and members and active != members[0] and not g["pinned"]:
                state = "degraded"
            elif g["strategy"] == "random" and not any(self.health.alive(n) for n in members):
                state = "degraded" if g["fallback"] == "direct" else "down"
            else:
                state = "ok"
            if active:
                active_name = self.tag_name(active)
            elif g["strategy"] == "random":
                active_name = f"случайный из {sum(1 for n in members if self.health.alive(n))} живых"
            else:
                active_name = "—"
            ru, rd = self.group_rates.get(g["id"], (0, 0))
            groups.append({k: g[k] for k in ("id", "name", "port", "enabled", "strategy", "fallback", "pinned", "routing")}
                          | {"active": active, "activeName": active_name, "state": state,
                             "upRate": round(ru), "downRate": round(rd)})
        nodes = {}
        for n in self.store.nodes:
            check = self.health.results.get(n["id"])
            ru, rd = self.node_rates.get(n["id"], (0, 0))
            t = self.totals.get(n["id"], {"up": 0, "down": 0})
            nodes[n["id"]] = {
                "alive": self.health.alive(n["id"]) if n["enabled"] else False,
                "delay": self.health.delay(n["id"]),
                "lastError": _short_reason(check.error) if check and not check.alive else "",
                "lastSeen": self.health.last_seen.get(n["id"]), "lastTry": int(check.ts) if check else None,
                "upRate": round(ru), "downRate": round(rd), "up": t["up"], "down": t["down"],
                "tspu": self.tspu.get(n["address"]) if not n.get("raw") else None,
                "delayHist": list(self.delay_hist.get(n["id"], ())),
            }
        return {
            "xray": {"running": x.running, "version": x.version, "pid": x.proc.pid if x.running else None,
                     "uptime": int(time.time() - x.started_at) if x.running else 0,
                     "restarts": x.restarts, "lastError": x.last_error},
            "traffic": {"upRate": round(self.total_rate[0]), "downRate": round(self.total_rate[1]),
                        "up": sum(t["up"] for t in self.totals.values()),
                        "down": sum(t["down"] for t in self.totals.values())},
            "groups": groups, "nodes": nodes, "sources": self.sources.status,
            "people": self._people_status(), "host": self.host.snapshot, "events": list(self.events)[:20],
        }

    def is_alive(self, node_id):
        return bool(self.health.alive(node_id))

    def person_view(self, person):
        """То, что человек видит на своей странице подписки."""
        status = self._people_status()[person["id"]]
        names = {g["id"]: g["name"] for g in self.store.groups}
        return {"lastSeen": status["lastSeen"], "used": status["up"] + status["down"],
                "reserves": [people.backup_name({"name": names[gid]}, backup)
                             for gid, found in people.backups(self.store.state, person).items() for backup in found],
                "countries": [{"name": g["name"], "ok": bool(g["direct"] or self.store.node(self.active.get(g["id"])))}
                              for g in people.accessible_groups(self.store.state, person)]}

    def traffic(self):
        days = [{"date": d, "nodes": self.days[d]} for d in sorted(self.days, reverse=True)[:31]]
        return {"interval": SAMPLE, "total": list(self.hist_total),
                "nodes": {k: list(v) for k, v in self.hist_nodes.items()},
                "totals": dict(self.totals), "days": days}

    # --- ТСПУ / РКН (cheburcheck.ru) -------------------------------------------
    async def tspu_check(self, target):
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=20, headers={"User-Agent": "xray-panel", "Accept": "application/json"}) as c:
                r = await c.get(CHEBURCHECK, params={"target": target})
            if r.status_code == 404:
                return {"target": target, "blocked": False, "error": "не найдено", "checkedAt": int(time.time())}
            if r.status_code == 429:
                return {"target": target, "blocked": None, "error": "слишком много запросов, повторите позже",
                        "checkedAt": int(time.time())}
            r.raise_for_status()
            d = r.json()
        except Exception as e:
            return {"target": target, "blocked": None, "error": f"cheburcheck недоступен: {e}", "checkedAt": int(time.time())}
        geo = d.get("geo") or {}
        return {"target": target, "blocked": bool(d.get("blocked")), "ips": d.get("ips", []),
                "blockedSubnets": d.get("blocked_subnets", []), "location": geo.get("location", ""),
                "org": geo.get("organisation", ""), "asn": geo.get("asn", ""), "country": geo.get("country_code", ""),
                "rknDomain": d.get("rkn_domain"), "error": "", "checkedAt": int(time.time())}

    async def tspu_refresh(self):
        addrs = []
        for n in self.store.nodes:
            if n["address"] and not n.get("raw") and n["address"] not in addrs:
                addrs.append(n["address"])
        for a in addrs:
            res = await self.tspu_check(a)
            old = self.tspu.get(a)
            if res["blocked"] is None and old and old.get("blocked") is not None:
                old["error"] = res["error"]
                continue
            if old and old.get("blocked") is False and res["blocked"]:
                self.event("error", f"ТСПУ: адрес {a} попал в реестр РКН!")
            self.tspu[a] = res
            await asyncio.sleep(2)
        self.save_json("tspu.json", self.tspu)

    async def _tspu_loop(self):
        await asyncio.sleep(15)
        while True:
            interval = self.store.state["settings"]["tspuInterval"]
            if interval:
                try:
                    await self.tspu_refresh()
                except Exception as e:
                    self.event("warn", f"ТСПУ-проверка: {e}")
            await asyncio.sleep((interval or 1) * 60)   # выключена — раз в минуту смотрим, не включили ли

    # --- импорт --------------------------------------------------------------
    async def import_links(self, text, gid=None):
        text = text.strip()
        errors = []
        if text.startswith(("http://", "https://")) and "\n" not in text:
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=20, follow_redirects=True,
                                             headers={"User-Agent": "v2rayN/7.0"}) as c:
                    r = await c.get(text)
                    r.raise_for_status()
                    text = r.text
            except Exception as e:
                raise ApplyError("Не удалось скачать подписку", str(e))
        try:
            parsed, errors = feed.parse(text)
        except feed.FeedError as e:
            raise ApplyError(str(e))
        added = []

        def mutate():
            for p in parsed:
                try:
                    added.append(self.store.add_node(p))
                except ValidationError as e:
                    errors.append(f"{p.get('name') or p.get('address')}: {e}")
            g = self.store.group(gid) if gid else None
            if g:
                g["nodes"] += [n["id"] for n in added]
        await self.apply(mutate)
        return {"added": added, "errors": errors}

    # --- диагностика узла ------------------------------------------------------
    async def test_node(self, nid):
        n = self.store.node(nid)
        if not n:
            raise ApplyError("Узел не найден")
        steps, verdict = [], ""
        seq0 = self.xray.seq
        t_start = time.time()
        addr = n["address"] or ((n.get("raw") or {}).get("settings", {}).get("vnext") or [{}])[0].get("address", "")
        port = n["port"]
        res = {"ok": False, "exitIp": "", "exitCountry": "", "latency": None}

        # 1. DNS
        ip = None
        t = time.time()
        try:
            infos = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(addr, port, type=socket.SOCK_STREAM), 5)
            ip = infos[0][4][0]
            steps.append({"name": "DNS", "ok": True, "detail": ip, "ms": _ms(t)})
        except Exception as e:
            steps.append({"name": "DNS", "ok": False, "detail": str(e) or "не разрешается", "ms": _ms(t)})
            verdict = "Имя сервера не разрешается в IP — проверьте адрес или DNS."

        # 2. TCP (Hysteria работает по UDP, порт так не проверить)
        if ip and n["protocol"] != "hysteria":
            t = time.time()
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), 6)
                w.close()
                steps.append({"name": "TCP-подключение", "ok": True, "detail": f"{ip}:{port} открыт", "ms": _ms(t)})
            except Exception as e:
                steps.append({"name": "TCP-подключение", "ok": False, "detail": _err(e), "ms": _ms(t)})
                verdict = ("Порт сервера не отвечает: сервер выключен, сменил порт, или IP заблокирован "
                           "(ТСПУ режет соединение до рукопожатия).")

        # 3. через прокси
        tport = self.meta["test_ports"].get(nid)
        if not n["enabled"]:
            steps.append({"name": "Через прокси", "ok": False, "detail": "узел выключен", "ms": 0})
            verdict = verdict or "Узел выключен — включите его, чтобы проверить работу через прокси."
        elif tport and not verdict:
            proxy = f"http://127.0.0.1:{tport}"
            t = time.time()
            try:
                async with httpx.AsyncClient(trust_env=False, proxy=proxy, timeout=12) as c:
                    r = await c.get(self.store.state["settings"]["probeURL"])
                res["latency"] = _ms(t)
                steps.append({"name": "Через прокси", "ok": r.status_code < 400,
                              "detail": f"HTTP {r.status_code} за {res['latency']} мс", "ms": res["latency"]})
                t = time.time()
                async with httpx.AsyncClient(trust_env=False, proxy=proxy, timeout=12) as c:
                    r = await c.get("http://ip-api.com/json/?fields=query,countryCode,country,isp")
                    j = r.json()
                res["exitIp"], res["exitCountry"] = j.get("query", ""), j.get("countryCode", "")
                steps.append({"name": "Внешний IP", "ok": True,
                              "detail": f"{j.get('query')} · {j.get('country', '')} · {j.get('isp', '')}", "ms": _ms(t)})
                res["ok"] = True
            except Exception as e:
                steps.append({"name": "Через прокси", "ok": False, "detail": _err(e), "ms": _ms(t)})

        # 4. ТСПУ
        if addr and self.store.state["settings"]["tspuInterval"]:
            tr = await self.tspu_check(addr)
            if tr["blocked"] is not None:
                self.tspu[addr] = tr
            steps.append({"name": "ТСПУ / реестр РКН", "ok": tr["blocked"] is False,
                          "detail": tr["error"] or (("В РЕЕСТРЕ: " + ", ".join(tr["blockedSubnets"] or [tr.get("rknDomain") or addr]))
                                                    if tr["blocked"] else f"не в реестре ({tr['location']}, {tr['org']})")})

        await asyncio.sleep(0.3)
        logs = [x["text"] for x in self.xray.lines
                if x["seq"] > seq0 and x["level"] != "access" and (nid in x["text"] or (ip and ip in x["text"]) or addr in x["text"]
                                                                     or "reality" in x["text"].lower())]
        joined = "\n".join(logs).lower()
        if not res["ok"] and not verdict:
            verdict = _diagnose(joined, n)
        if res["ok"]:
            verdict = f"Узел работает: выход через {res['exitIp']} ({res['exitCountry']}), задержка {res['latency']} мс."
        check = self.health.results.get(nid)
        if check and not check.alive:
            logs.append("последняя проверка: " + check.error)
        return res | {"verdict": verdict, "steps": steps, "logs": logs[-30:], "duration": _ms(t_start)}


def _last_month(days):
    return {day: days[day] for day in sorted(days)[-31:]}


def _people_inbound(config):
    return next((i for i in config["inbounds"] if i["tag"] == people.INBOUND_TAG), None)


def _clients(config):
    inbound = _people_inbound(config)
    return {c["email"]: c for c in inbound["settings"]["clients"]} if inbound else {}


def _without_clients(config):
    if not config:
        return None
    return config | {"inbounds": [i | {"settings": i["settings"] | {"clients": []}} if i["tag"] == people.INBOUND_TAG
                                  else i for i in config["inbounds"]]}


def _ms(t):
    return int((time.time() - t) * 1000)


def _err(e):
    s = str(e) or e.__class__.__name__
    if isinstance(e, (asyncio.TimeoutError, httpx.TimeoutException)):
        s = "таймаут"
    return s[:200]


def _short_reason(r):
    r = r or ""
    for key, text in (("real certificate", "REALITY: сервер вернул настоящий сертификат"),
                      ("context deadline exceeded", "таймаут проверки"),
                      ("connection refused", "соединение отклонено"),
                      ("i/o timeout", "таймаут соединения"),
                      ("closed pipe", "соединение закрыто сервером"),
                      ("EOF", "соединение оборвано (EOF)")):
        if key in r:
            return text
    return r.split(">")[-1].strip()[:160]


def _diagnose(logs, n):
    if "real certificate" in logs:
        return ("REALITY: сервер отвечает настоящим сертификатом сайта-маски. Почти всегда это неверные "
                "publicKey / shortId / SNI, ЛИБО трафик этого сервера уже идёт через другой прокси "
                "(двойное проксирование — проверьте, что мини-сервер исключён из XKeen на роутере).")
    if "invalid connection" in logs or "reality" in logs and "failed" in logs:
        return "Рукопожатие REALITY не проходит — проверьте publicKey, shortId, SNI и отпечаток (fingerprint)."
    if "invalid user" in logs or "invalid request user" in logs:
        return "Сервер не принимает пользователя — проверьте UUID / пароль и flow."
    if "connection reset" in logs or "eof" in logs:
        return ("Соединение сбрасывается после подключения — похоже на блокировку ТСПУ по протоколу/SNI "
                "или на неверный flow/UUID.")
    if "timeout" in logs or "deadline" in logs:
        return "Сервер не отвечает на рукопожатие (таймаут) — возможна блокировка ТСПУ или сервер перегружен."
    if "tls" in logs and "certificate" in logs:
        return "Ошибка TLS-сертификата — проверьте SNI или включите allowInsecure для самоподписанного сертификата."
    if n.get("security") == "reality":
        return "TCP открыт, но через прокси трафик не идёт. Попробуйте сменить отпечаток (chrome ↔ firefox) и проверьте ключи."
    return "TCP открыт, но через прокси трафик не идёт — смотрите журнал ниже."
