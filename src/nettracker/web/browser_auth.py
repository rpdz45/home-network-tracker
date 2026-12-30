"""Browser login/logout routes; explicitly installed by the application."""

import hmac
import secrets
from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from nettracker.config import is_loopback
from nettracker.web.sessions import SessionCapacityError, SessionStore

COOKIE_NAME = "nettracker_session"
PREAUTH_COOKIE = "nettracker_login_csrf"
MAX_BYTES = 4096
MAX_AGE = 8 * 3600


def _matches(expected: str, supplied: str | None) -> bool:
    if not supplied:
        return False
    return secrets.compare_digest(expected.encode(), supplied.encode())


async def _form(request: Request, fields: set[str]) -> dict[str, str]:
    origin = request.headers.get("origin")
    if (origin is not None and origin != str(request.base_url).rstrip("/")) or (
        request.headers.get("sec-fetch-site") == "cross-site"
    ):
        raise HTTPException(403, "Origine refusée")
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media != "application/x-www-form-urlencoded":
        raise HTTPException(415, "Formulaire attendu")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Requête trop volumineuse")
        body.extend(chunk)
    try:
        values = parse_qs(
            body.decode("utf-8"),
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=len(fields),
            encoding="utf-8",
            errors="strict",
        )
    except (ValueError, UnicodeError):
        raise HTTPException(422, "Formulaire invalide") from None
    if set(values) != fields or any(len(items) != 1 for items in values.values()):
        raise HTTPException(422, "Champs invalides")
    return {key: items[0] for key, items in values.items()}


def _local_host(request: Request) -> bool:
    """Refuse other host names: a hostile domain can be pointed at 127.0.0.1 (DNS rebinding)."""
    try:
        host = urlsplit("//" + request.headers.get("host", "")).hostname
    except ValueError:
        return False
    return host is not None and is_loopback(host)


def install_browser_auth(
    app: FastAPI,
    credential: str | None,
    *,
    sessions: SessionStore | None = None,
    templates: Jinja2Templates | None = None,
) -> Callable[[Request], None]:
    """Install once, instead of legacy login routes; return the auth dependency.

    Without a credential there is no login: the server listens on this computer only, the
    Host header must name it, and forms stay bound to a secret of this process.
    Use one process. HTTPS termination and trusted
    forwarded headers are deployment responsibilities. Bearer does not create a
    browser session. The supplied store must use the default eight-hour TTL.
    """
    store = sessions if sessions is not None else SessionStore()
    key = secrets.token_bytes(32)
    local_session = secrets.token_urlsafe(32)
    pages = templates or Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

    def signature(purpose: str, value: str) -> str:
        return hmac.digest(key, f"{purpose}:{value}".encode(), "sha256").hex()

    def cookie(response: Response, request: Request, name: str, value: str, age: int) -> None:
        response.set_cookie(
            name,
            value,
            max_age=age,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            path="/",
        )

    def page(
        request: Request, name: str, context: dict[str, object], status: int = 200
    ) -> Response:
        return pages.TemplateResponse(
            request,
            name,
            context,
            status_code=status,
            headers={"Cache-Control": "no-store", "Referrer-Policy": "same-origin"},
        )

    def login_form(request: Request, nonce: str, *, error: bool = False) -> Response:
        context = {"csrf": signature("login", nonce), "error": error}
        response = page(request, "login.html", context, 401 if error else 200)
        cookie(response, request, PREAUTH_COOKIE, nonce, 600)
        return response

    def browser_session(request: Request) -> str:
        session = store.resolve(request.cookies.get(COOKIE_NAME))
        if session is None:
            raise HTTPException(303, headers={"Location": "/login"})
        return session

    def require_auth(request: Request) -> None:
        if not credential:
            if not _local_host(request):
                raise HTTPException(400, "Adresse refusée : utilisez http://127.0.0.1")
            request.state.browser_session_id = local_session
            request.state.local_access = True
            return
        header = request.headers.get("authorization")
        if header is None:
            request.state.browser_session_id = browser_session(request)
            return
        scheme, _, supplied = header.partition(" ")
        if scheme.lower() != "bearer" or not _matches(credential, supplied.strip()):
            raise HTTPException(401, "unauthorized")

    @app.get("/login")
    def login_page(request: Request) -> Response:
        if not credential:
            return RedirectResponse("/", 303)
        return login_form(request, secrets.token_urlsafe(32))

    @app.post("/login")
    async def login(request: Request) -> Response:
        if not credential:
            return RedirectResponse("/", 303)
        form = await _form(request, {"token", "csrf"})
        nonce = request.cookies.get(PREAUTH_COOKIE, "")
        if len(nonce) != 43 or not _matches(signature("login", nonce), form["csrf"]):
            raise HTTPException(403, "Protection CSRF invalide")
        if not _matches(credential, form["token"]):
            return login_form(request, nonce, error=True)
        try:
            session = store.issue()
        except SessionCapacityError:
            raise HTTPException(503, "Connexion temporairement indisponible") from None
        store.revoke(request.cookies.get(COOKIE_NAME))
        response = RedirectResponse("/", 303, headers={"Cache-Control": "no-store"})
        cookie(response, request, COOKIE_NAME, session, MAX_AGE)
        response.delete_cookie(PREAUTH_COOKIE, path="/")
        return response

    @app.get("/logout")
    def logout_page(request: Request) -> Response:
        session = browser_session(request)
        request.state.browser_session_id = session
        return page(request, "logout.html", {"csrf": signature("logout", session)})

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        session = browser_session(request)
        form = await _form(request, {"csrf"})
        if not _matches(signature("logout", session), form["csrf"]):
            raise HTTPException(403, "Protection CSRF invalide")
        store.revoke(session)
        response = RedirectResponse("/login", 303, headers={"Cache-Control": "no-store"})
        response.delete_cookie(COOKIE_NAME, path="/")
        return response

    return require_auth
