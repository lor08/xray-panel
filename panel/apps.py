"""Копии приложений для людей: GitHub без VPN может не открыться, а VPN без приложения не включить.

Раз в полдня берём свежий выпуск из официального репозитория и сверяем контрольную сумму с GitHub.
"""
import asyncio
import hashlib
import os
import re
import shutil
import time

import httpx

CHECK_EVERY, RETRY_AFTER_ERROR = 12 * 3600, 3600
KEEP_FREE = 500 * 1024 * 1024
CATALOG = {     # id -> (репозиторий, имя файла)
    "happ-android": ("Happ-proxy/happ-android", r"Happ\.apk"),
    "happ-windows": ("Happ-proxy/happ-desktop", r"setup-Happ\.x64\.exe"),
    "happ-mac": ("Happ-proxy/happ-desktop", r"Happ\.macOS\.universal\.dmg"),
    "v2rayng": ("2dust/v2rayNG", r"v2rayNG_[\d.]+_universal\.apk"),
    "v2rayn": ("2dust/v2rayN", r"v2rayN-windows-64\.zip"),
    "v2rayn-linux": ("2dust/v2rayN", r"v2rayN-linux-64\.deb"),
}


class Apps:
    def __init__(self, panel):
        self.panel = panel
        self.dir = os.path.join(panel.data_dir, "apps")
        self.files = panel.load_json("apps.json", {})       # id -> {version, name, size}

    def path(self, app_id):
        """Файл на диске или None, если копии нет."""
        info = self.files.get(app_id)
        path = info and self._path(app_id, info["name"])
        return path if path and os.path.exists(path) else None

    def release_page(self, app_id):
        return f"https://github.com/{CATALOG[app_id][0]}/releases/latest"

    async def loop(self):
        while True:
            server = self.panel.store.state["peopleServer"]
            pause = CHECK_EVERY
            if not server["hostApps"]:
                self.remove_all()
            elif server["enabled"] and server["subscriptionUrl"]:
                if not await self.refresh():
                    pause = RETRY_AFTER_ERROR
            else:
                pause = 60
            await asyncio.sleep(pause)

    def remove_all(self):
        shutil.rmtree(self.dir, ignore_errors=True)
        self.files = {}

    async def refresh(self):
        """→ удалось ли обновить всё."""
        ok = True
        async with httpx.AsyncClient(trust_env=False, follow_redirects=True, timeout=30,
                                     headers={"User-Agent": "xray-panel"}) as client:
            for app_id in CATALOG:
                try:
                    await self._update(client, app_id)
                except (httpx.HTTPError, OSError, ValueError, KeyError) as e:
                    ok = False
                    self.panel.event("warn", f"приложение {app_id}: не удалось обновить копию: {e or type(e).__name__}")
        return ok

    async def _update(self, client, app_id):
        repo, pattern = CATALOG[app_id]
        response = await client.get(f"https://api.github.com/repos/{repo}/releases/latest")
        release = response.raise_for_status().json()
        asset = next((a for a in release["assets"] if re.fullmatch(pattern, a["name"])), None)
        if not asset:
            raise ValueError("в выпуске нет нужного файла")
        version = release["tag_name"]
        if self.path(app_id) and self.files[app_id]["version"] == version:
            return
        algorithm, _, expected = (asset.get("digest") or "").partition(":")
        if algorithm != "sha256":
            raise ValueError("GitHub не сообщил контрольную сумму")
        os.makedirs(self.dir, exist_ok=True)
        if shutil.disk_usage(self.dir).free < asset["size"] + KEEP_FREE:
            raise ValueError("мало места на диске")
        partial = os.path.join(self.dir, app_id + ".part")
        try:
            if await self._download(client, asset["browser_download_url"], partial) != expected:
                raise ValueError("контрольная сумма не совпала")
            previous = self.path(app_id)
            path = self._path(app_id, asset["name"])
            os.replace(partial, path)
            if previous and previous != path:
                os.remove(previous)
        finally:
            if os.path.exists(partial):
                os.remove(partial)
        self.files[app_id] = {"version": version, "name": asset["name"], "size": asset["size"], "ts": int(time.time())}
        self.panel.save_json("apps.json", self.files)

    async def _download(self, client, url, path):
        digest = hashlib.sha256()
        with open(path, "wb") as f:
            async with client.stream("GET", url) as response:
                response.raise_for_status()
                async for chunk in response.aiter_bytes(1 << 18):
                    digest.update(chunk)
                    f.write(chunk)
        return digest.hexdigest()

    def _path(self, app_id, name):
        return os.path.join(self.dir, f"{app_id}-{os.path.basename(name)}")
