"""Источники: подписки, которые панель сама обновляет по расписанию."""
import asyncio
import time

import httpx

from . import feed, xraygen
from .store import ValidationError, clean_node

MAX_FEED_BYTES = 10 * 1024 * 1024
RETRY_AFTER_ERROR = 3600
CHECK_EVERY = 60


class Sources:
    def __init__(self, panel):
        self.panel = panel
        self.status = panel.load_json("sources.json", {})
        self._refreshing = set()

    async def loop(self):
        while True:
            for source in list(self.panel.store.sources):
                if self._is_due(source):
                    await self.refresh(source["id"])
            await asyncio.sleep(CHECK_EVERY)

    def _is_due(self, source):
        if not source["enabled"]:
            return False
        status = self.status.get(source["id"], {})
        pause = source["interval"] * 3600
        if status.get("error"):
            pause = min(pause, RETRY_AFTER_ERROR)
        return time.time() >= status.get("lastTry", 0) + pause

    async def refresh(self, sid):
        """Обновить узлы источника. Ошибка не меняет узлы, а попадает в статус и журнал."""
        source = self.panel.store.source(sid)
        if not source or sid in self._refreshing:
            return self.status.get(sid, {})
        self._refreshing.add(sid)
        try:
            result = await self._refresh(dict(source))
            status = {"lastOk": int(time.time()), "error": "", **result}
        except Exception as e:                      # чужой ответ не должен ронять цикл обновления
            previous = self.status.get(sid, {})
            status = {**previous, "error": _describe(e)}
            if previous.get("error") != status["error"]:
                self.panel.event("error", f"источник «{source['name']}»: {status['error']}")
        finally:
            self._refreshing.discard(sid)
        status["lastTry"] = int(time.time())
        if self.panel.store.source(sid):
            self.status[sid] = status
            self._save()
        return status

    async def _refresh(self, source):
        text, usage = await _download(source)
        parsed, notes = feed.parse(text)
        usable, rejected = await self._drop_unusable(parsed)
        if not usable:
            raise feed.FeedError("Xray не принял ни один сервер: " + "; ".join(rejected)[:300])

        def sync():
            current = self.panel.store.source(source["id"])
            if not current or current["url"] != source["url"]:
                raise ValidationError("источник изменили во время обновления")
            return self.panel.store.sync_source(source["id"], usable, time.time())

        changes = await self.panel.apply(sync)
        if changes["added"] or changes["removed"]:
            self.panel.event("info", f"источник «{source['name']}»: добавлено {changes['added']}, "
                                     f"удалено {changes['removed']}")
        return {"count": len(usable), "notes": notes + rejected, "usage": usage}

    async def _drop_unusable(self, parsed):
        """Один плохой сервер не должен блокировать обновление остальных."""
        valid, rejected = [], []
        for data in parsed:
            try:
                clean_node(data, "n-check")
                valid.append(data)
            except ValidationError as e:
                rejected.append(f"{data['name']}: {e}")
        if not valid or (await self._accepted_by_xray(valid))[0]:
            return valid, rejected
        usable = []
        for data in valid:
            ok, output = await self._accepted_by_xray([data])
            if ok:
                usable.append(data)
            else:
                rejected.append(f"{data['name']}: {output.splitlines()[-1][-200:] if output else 'отклонён xray'}")
        return usable, rejected

    async def _accepted_by_xray(self, parsed):
        nodes = [clean_node(data, f"n-check{i}") for i, data in enumerate(parsed)]
        return await self.panel.xray.test_config(xraygen.nodes_only(nodes))

    def forget(self, sid):
        self.status.pop(sid, None)
        self._save()

    def _save(self):
        self.panel.save_json("sources.json", self.status)


async def _download(source):
    """→ (текст, расход трафика). Адрес подписки секретный, в ошибки его не включаем."""
    headers = {"User-Agent": source["userAgent"]}
    if source["hwid"]:
        headers |= {"x-hwid": source["hwid"], "x-device-os": "Linux", "x-ver-os": "Linux",
                    "x-device-model": "Server"}
    body = bytearray()
    async with httpx.AsyncClient(trust_env=False, timeout=30, follow_redirects=True, headers=headers) as client:
        async with client.stream("GET", source["url"]) as response:
            if response.status_code != 200:
                raise feed.FeedError(f"Сервер подписки ответил HTTP {response.status_code}")
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_FEED_BYTES:
                    raise feed.FeedError("Подписка слишком большая")
            return body.decode("utf-8", "replace"), _usage(response.headers.get("subscription-userinfo", ""))


def _usage(header):
    """upload=0; download=16; total=0; expire=1799141762 → словарь чисел."""
    pairs = (part.strip().partition("=") for part in header.split(";"))
    return {k: int(v) for k, _, v in pairs if k in ("upload", "download", "total", "expire") and v.isdigit()}


def _describe(error):
    if isinstance(error, httpx.TimeoutException):
        return "Сервер подписки не ответил вовремя"
    if isinstance(error, (httpx.HTTPError, httpx.InvalidURL)):
        return f"Не удалось скачать подписку ({type(error).__name__})"
    return str(error)[:400] or type(error).__name__
