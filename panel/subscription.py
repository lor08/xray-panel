"""Публичная часть: подписка человека. Отдельное приложение, чтобы наружу не попал API панели."""
import base64
import html
import json
import os
import secrets
import string
import time
from urllib.parse import quote

import segno
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse

from . import client_config, people
from .apps import CATALOG

UPDATE_HOURS = 6
# Happ: проверка списка через прокси — это TLS-рукопожатие на каждую страну разом, из-за них провайдер режет связь.
PING_TYPE = "icmp"
ONLINE_SECONDS = 90
TITLE_LIMIT = 25    # ограничение Happ
HEADERS = {
    "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
}

with open(os.path.join(os.path.dirname(__file__), "subscription.html"), encoding="utf-8") as f:
    PAGE = string.Template(f.read())
HELP_DIR = os.path.join(os.path.dirname(__file__), "help")
HELP_IMAGES = frozenset(os.listdir(HELP_DIR))


def url(state, person):
    base = state["peopleServer"]["subscriptionUrl"]
    return f"{base}/s/{person['token']}" if base else ""


def qr(text):
    return segno.make(text, error="m").svg_data_uri(scale=6, border=3, light="#fff") if text else ""


def create_app(panel):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/s/{token}")
    async def subscription(token: str, request: Request):
        state = panel.store.state
        person = _find(state, token)
        if not person:
            return _not_found()
        if _is_browser(request):
            return HTMLResponse(_page(state, person, panel), headers=HEADERS)
        title = base64.b64encode(state["peopleServer"]["title"][:TITLE_LIMIT].encode()).decode()
        headers = HEADERS | {"profile-title": "base64:" + title, "profile-update-interval": str(UPDATE_HOURS),
                             "ping-type": PING_TYPE}
        agent = request.headers.get("user-agent", "")
        if client_config.supports(agent) and client_config.needed(state, person):
            nested = agent.lower().startswith("happ/")
            return JSONResponse(client_config.build(state, person, panel.is_alive, nested), headers=headers)
        links = "\n".join(x["link"] for x in people.links(state, person))
        return PlainTextResponse(base64.b64encode(links.encode()).decode(), headers=headers)

    @app.get("/s/{token}/status")
    async def status(token: str):
        person = _find(panel.store.state, token)
        return JSONResponse(_status(panel, person), headers=HEADERS) if person else _not_found()

    @app.get("/s/{token}/app/{app_id}")
    async def download(token: str, app_id: str):
        if not _find(panel.store.state, token) or app_id not in CATALOG:
            return _not_found()
        path = panel.apps.path(app_id)
        if not path:
            return RedirectResponse(panel.apps.release_page(app_id), headers=HEADERS)
        return FileResponse(path, filename=panel.apps.files[app_id]["name"], headers=HEADERS)

    @app.get("/s/{token}/help/{name}")
    async def help_image(token: str, name: str):
        if not _find(panel.store.state, token) or name not in HELP_IMAGES:
            return _not_found()
        return FileResponse(os.path.join(HELP_DIR, name), media_type="image/webp",
                            headers=HEADERS | {"Cache-Control": "private, max-age=86400"})

    return app


def _not_found():
    return PlainTextResponse("Not found", status_code=404, headers=HEADERS)


def _status(panel, person):
    view = panel.person_view(person)
    return view | {"online": time.time() - (view["lastSeen"] or 0) < ONLINE_SECONDS}


def _find(state, token):
    if not state["peopleServer"]["enabled"]:
        return None
    return next((p for p in state["people"]
                 if p["enabled"] and secrets.compare_digest(p["token"].encode(), token.encode())), None)


def _is_browser(request):
    """Приложения просят «что угодно», страницу показываем только браузеру."""
    return "text/html" in request.headers.get("accept", "") and "Mozilla" in request.headers.get("user-agent", "")


def _page(state, person, panel):
    link, title = url(state, person), state["peopleServer"]["title"]
    # В JSON внутри <script> не должно быть «<»: иначе имя страны могло бы закрыть тег.
    status = json.dumps(_status(panel, person), ensure_ascii=False).replace("<", "\\u003c")
    return PAGE.substitute(
        title=html.escape(title), name=html.escape(person["name"]), url=html.escape(link), qr=qr(link), status=status,
        base=html.escape(f"/s/{person['token']}"),
        v2rayng=html.escape(f"v2rayng://install-sub?url={quote(link, safe='')}#{quote(title)}"))
