"""Публичная часть: подписка человека. Отдельное приложение, чтобы наружу не попал API панели."""
import base64
import html
import os
import secrets
import string

import segno
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, PlainTextResponse

from . import people

UPDATE_HOURS = 6
# Happ: проверка списка через прокси — это TLS-рукопожатие на каждую страну разом, из-за них провайдер режет связь.
PING_TYPE = "icmp"
TITLE_LIMIT = 25    # ограничение Happ
HEADERS = {
    "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
}

with open(os.path.join(os.path.dirname(__file__), "subscription.html"), encoding="utf-8") as f:
    PAGE = string.Template(f.read())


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
            return PlainTextResponse("Not found", status_code=404, headers=HEADERS)
        if _is_browser(request):
            return HTMLResponse(_page(state, person), headers=HEADERS)
        links = "\n".join(x["link"] for x in people.links(state, person))
        title = base64.b64encode(state["peopleServer"]["title"][:TITLE_LIMIT].encode()).decode()
        return PlainTextResponse(base64.b64encode(links.encode()).decode(), headers=HEADERS | {
            "profile-title": "base64:" + title, "profile-update-interval": str(UPDATE_HOURS),
            "ping-type": PING_TYPE})

    return app


def _find(state, token):
    if not state["peopleServer"]["enabled"]:
        return None
    return next((p for p in state["people"]
                 if p["enabled"] and secrets.compare_digest(p["token"].encode(), token.encode())), None)


def _is_browser(request):
    """Приложения просят «что угодно», страницу показываем только браузеру."""
    return "text/html" in request.headers.get("accept", "") and "Mozilla" in request.headers.get("user-agent", "")


def _page(state, person):
    link = url(state, person)
    return PAGE.substitute(title=html.escape(state["peopleServer"]["title"]), name=html.escape(person["name"]),
                           url=html.escape(link), qr=qr(link))
