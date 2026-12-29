"""Живы ли узлы: плановые проверки xray плюс свои, когда трафик людей остаётся без ответа.

Плановая проверка редкая, иначе сервер постоянно открывал бы десятки соединений за границу.
Поэтому молчание узла под нагрузкой — повод проверить его сразу, но решает проверка, а не молчание:
не отвечать мог и один сайт.
"""
import asyncio
import collections
import time

import httpx

SILENCE = 8                 # столько секунд запросы уходят, а ответов нет
IN_USE = 60                 # группой пользовались недавно: её активный узел проверяем раз в столько же
RECENT = 20                 # не проверять чаще
PROBE_TIMEOUT = 6
RETRY_FIRST, RETRY_MAX = 120, 3600      # нерабочий узел перепроверяем всё реже
CONTROL_NODES = 3
MAX_RETRIES_AT_ONCE = 2
# Переходить на более быстрый узел, только если он быстрее заметно: каждая смена страны
# меняет адрес, и сайты просят войти заново.
FASTER_RATIO, FASTER_MS = 0.7, 50

Result = collections.namedtuple("Result", "alive delay ts error")


class Health:
    def __init__(self, panel):
        self.panel = panel
        self.results = {}           # tag -> последняя проверка, плановая или своя
        self.last_seen = {}         # tag -> когда узел отвечал
        self._silence = {}          # группа или узел -> [с какого времени, сколько замеров]
        self._used = {}             # gid -> когда был трафик
        self._retry = {}            # tag -> [когда, пауза]
        self._checking = {}         # tag -> задача
        self._outage = False

    def alive(self, tag):
        """True / False / None — ещё не проверялся."""
        result = self.results.get(tag)
        return result.alive if result else None

    def delay(self, tag):
        result = self.results.get(tag)
        return result.delay if result and result.alive else None

    def fastest(self, tags, current):
        """Самый быстрый живой узел; текущий сохраняем, если выигрыш небольшой."""
        alive = [t for t in tags if self.alive(t)]
        if not alive:
            unknown = [t for t in tags if self.alive(t) is None]
            return current if current in unknown else (unknown[0] if unknown else None)
        best = min(alive, key=lambda t: self.delay(t) or 0)
        if current in alive:
            now, new = self.delay(current) or 0, self.delay(best) or 0
            if not (new < now * FASTER_RATIO and now - new >= FASTER_MS):
                return current
        return best

    # --- новые данные -----------------------------------------------------------
    def observe(self, observatory):
        """Плановые проверки xray."""
        for tag, o in observatory.items():
            tried = o.get("last_try_time")
            known = self.results.get(tag)
            if tried and (not known or tried > known.ts):
                self._record(tag, Result(bool(o.get("alive")), o.get("delay"), tried, o.get("last_error_reason") or ""))

    def watch_traffic(self, groups, nodes, now):
        """groups, nodes: id -> (отправлено, получено) с прошлого замера → [(id, насколько свежей проверки хватит)].

        Нужны оба: группа видит запросы, даже если до узла не дозвониться, а узел — что молчит именно он
        (группе локальный прокси сам отвечает «соединение установлено»).
        """
        for gid, (up, down) in groups.items():
            if up or down:
                self._used[gid] = now
        for key, (up, down) in {**groups, **nodes}.items():
            if down:
                self._silence.pop(key, None)
            elif up:
                self._silence.setdefault(key, [now, 0])[1] += 1
        silent = [key for key, (since, samples) in self._silence.items() if samples >= 2 and now - since >= SILENCE]
        for key in silent:
            del self._silence[key]
        in_use = [gid for gid, last in self._used.items() if now - last < IN_USE and gid not in silent]
        return [(key, RECENT) for key in silent] + [(gid, IN_USE) for gid in in_use]

    # --- проверки ---------------------------------------------------------------
    def schedule(self, groups, nodes, now):
        for key, max_age in self.watch_traffic(groups, nodes, now):
            tag = key if key in nodes else self.panel.active.get(key)
            result = self.results.get(tag)
            # Нерабочий ждёт своей перепроверки по расписанию.
            if self.panel.store.node(tag) and (not result or result.alive and now - result.ts >= max_age):
                self._start(tag, self._verify)
        members = {t for g in self.panel.store.groups if g["enabled"] for t in g["nodes"]}
        for tag, (when, _) in list(self._retry.items()):
            if tag not in members:
                del self._retry[tag]
            elif now >= when and len(self._checking) < MAX_RETRIES_AT_ONCE:
                self._start(tag, self._recheck)

    def stop(self):
        for task in self._checking.values():
            task.cancel()

    def _start(self, tag, check):
        if tag in self._checking or tag not in self.panel.meta["test_ports"]:
            return
        task = self._checking[tag] = asyncio.create_task(check(tag))
        task.add_done_callback(lambda _: self._checking.pop(tag, None))

    async def _recheck(self, tag):
        self._record(tag, await self._probe(tag))

    async def _verify(self, tag):
        """Нерабочим узел считаем после двух неудач, если в то же время отвечает кто-то другой."""
        result = await self._probe(tag)
        if not result.alive:
            if not await self._others_work(tag):
                if not self._outage:
                    self.panel.event("warn", "узлы не отвечают все сразу — похоже, пропала связь у самого сервера, ничего не переключаю")
                self._outage = True
                return
            result = await self._probe(tag)
        self._outage = False
        self._record(tag, result)

    async def _others_work(self, tag):
        others = sorted((t for t in self.panel.meta["test_ports"] if t != tag and self.alive(t)),
                        key=lambda t: self.delay(t) or 0)[:CONTROL_NODES]
        results = await asyncio.gather(*(self._probe(t) for t in others))
        for other, result in zip(others, results):
            if result.alive:
                self._record(other, result)
        if others:
            return any(r.alive for r in results)
        return await self._probe_directly()

    async def _probe_directly(self):
        return (await self._request(None)).alive

    async def _probe(self, tag):
        return await self._request(f"http://127.0.0.1:{self.panel.meta['test_ports'].get(tag, 1)}")

    async def _request(self, proxy):
        start = time.time()
        try:
            async with httpx.AsyncClient(trust_env=False, proxy=proxy, timeout=PROBE_TIMEOUT) as client:
                response = await asyncio.wait_for(
                    client.get(self.panel.store.state["settings"]["probeURL"]), PROBE_TIMEOUT)
            alive, error = response.status_code < 400, f"HTTP {response.status_code}"
        except (httpx.HTTPError, asyncio.TimeoutError) as e:
            alive, error = False, str(e) or "нет ответа"
        now = time.time()
        return Result(alive, round((now - start) * 1000) if alive else None, now, "" if alive else error)

    def _record(self, tag, result):
        self.results[tag] = result
        if result.alive:
            self.last_seen[tag] = int(result.ts)
            self._retry.pop(tag, None)
        else:
            pause = min(self._retry[tag][1] * 2, RETRY_MAX) if tag in self._retry else RETRY_FIRST
            self._retry[tag] = [result.ts + pause, pause]
