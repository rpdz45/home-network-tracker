"""Local dashboard with explicit device edits and router diagnostics."""

import hmac
import logging
import secrets
import sqlite3
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, TypeVar
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from nettracker.config import Settings
from nettracker.db import Repository, connect
from nettracker.db.device_edits import DEVICE_TYPES, mark_known, update_identity
from nettracker.db.health import CollectorHealth, collector_health
from nettracker.db.network_identity import (
    current_observations,
    describe,
    identity_summaries,
    local_roles,
)
from nettracker.discovery.autoscan import Probes
from nettracker.discovery.network import detect_network
from nettracker.errors import NetTrackerError
from nettracker.monitor.follow import NetworkFollower
from nettracker.routers.control_guards import ControlGuards
from nettracker.web import queries
from nettracker.web.assets import SECURITY_HEADERS as SECURITY_HEADERS
from nettracker.web.assets import headers_for, install_static_files
from nettracker.web.browser_auth import COOKIE_NAME as COOKIE_NAME
from nettracker.web.browser_auth import install_browser_auth
from nettracker.web.formatting import paris_datetime
from nettracker.web.identity_view import identity_rows
from nettracker.web.livebox_confirmations import install_livebox_confirmation_routes
from nettracker.web.router_dashboard import install_router_dashboard
from nettracker.web.scan_dashboard import Detector, install_scan
from nettracker.web.sessions import SessionStore
from nettracker.web.timeseries import load_series, load_strips

logger = logging.getLogger(__name__)
Result = TypeVar("Result")

COOKIE_MAX_AGE = 8 * 3600
MAX_LOGIN_BYTES = 4096
TEMPLATES_DIR = Path(__file__).parent / "templates"
ERROR_TITLES = {
    401: "Accès refusé",
    403: "Action refusée",
    404: "Page introuvable",
    409: "Demande expirée",
    422: "Demande invalide",
    429: "Trop de demandes",
    503: "Service indisponible",
}


def _expected_credential(settings: Settings) -> str | None:
    configured = settings.api.token
    if configured is None or not settings.api.login_required:
        return None
    return configured.get_secret_value() or None


def _matches(expected: str, supplied: str | None) -> bool:
    if not supplied:
        return False
    return secrets.compare_digest(supplied.encode(), expected.encode())


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


def _health_view(health: CollectorHealth) -> tuple[str, str]:
    if health.last_success_at is None:
        return "aucun scan réussi", "warn"
    if health.stale:
        return "périmé", "bad"
    return "OK", "ok"


async def _read_limited(request: Request, limit: int) -> bytes | None:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            return None
        body.extend(chunk)
    return bytes(body)


def _save_device(settings: Settings, device_id: int, form: dict[str, list[str]]) -> None:
    check = queries.open_readonly(settings.database_path)
    check.close()
    conn = connect(settings.database_path)
    try:
        with Repository(conn).transaction():
            update_identity(
                conn, device_id, alias=form["alias"][0], device_type=form["device_type"][0]
            )
            if form.get("mark_known") == ["yes"]:
                mark_known(conn, device_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Appareil introuvable") from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=422, detail="Modification invalide ou appareil non modifiable"
        ) from exc
    finally:
        conn.close()


def create_app(
    settings: Settings,
    *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    livebox_guard: ControlGuards[Result] | None = None,
    livebox_control_enabled: bool = False,
    network_detector: Detector = detect_network,
    scan_probes: Probes | None = None,
    follower: NetworkFollower | None = None,
) -> FastAPI:
    """Build the dashboard; Livebox control needs explicit server-side injection.

    No adapter is constructed here. The caller owns trusted inventory resolution,
    adapter validation and read-back verification. Use a single process.
    Enabled confirmations require a valid Livebox ControlResult for success;
    an executor returning None is no longer reported as a successful command.
    """
    expected = _expected_credential(settings)
    if type(livebox_control_enabled) is not bool:
        raise ValueError("livebox_control_enabled must be a bool")
    if livebox_control_enabled and (expected is None or livebox_guard is None):
        raise ValueError("Livebox control requires a login and a server-owned guard")
    csrf_key = secrets.token_bytes(32)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.filters["paris_datetime"] = paris_datetime
    app = FastAPI(title="Home Network Tracker", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.livebox_control_navigation = False
    sessions = SessionStore()
    install_static_files(app)
    require_auth = install_browser_auth(app, expected, sessions=sessions, templates=templates)
    if livebox_control_enabled and livebox_guard is not None:
        install_livebox_confirmation_routes(app, sessions, livebox_guard, enabled=True)
        app.state.livebox_control_navigation = True

    def csrf_for(device_id: int) -> str:
        return hmac.digest(csrf_key, str(device_id).encode(), "sha256").hex()

    @contextmanager
    def database() -> Iterator[sqlite3.Connection]:
        conn = queries.open_readonly(settings.database_path)
        try:
            yield conn
        finally:
            conn.close()

    def error_page(
        request: Request, status: int, message: str, headers: Mapping[str, str] | None = None
    ) -> Response:
        context = {"title": ERROR_TITLES.get(status, "Erreur"), "message": message}
        return templates.TemplateResponse(
            request, "error.html", context, status_code=status, headers=headers
        )

    @app.middleware("http")
    async def security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        for name, value in headers_for(request.url.path).items():
            response.headers[name] = value
        return response

    @app.exception_handler(NetTrackerError)
    async def database_unavailable(request: Request, exc: Exception) -> Response:
        logger.warning("dashboard request failed: %s", type(exc).__name__)
        message = "Service indisponible : base de données non prête."
        if _wants_html(request):
            return error_page(request, 503, message)
        return PlainTextResponse(message, 503)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if exc.status_code >= 400 and _wants_html(request):
            return error_page(request, exc.status_code, str(exc.detail), exc.headers)
        return await http_exception_handler(request, exc)

    protected = APIRouter(dependencies=[Depends(require_auth)])

    @protected.get("/", response_class=HTMLResponse)
    def devices_page(request: Request) -> Response:
        threshold = settings.health.stale_after_minutes * 60
        with database() as conn:
            devices = queries.list_devices(conn)
            now = clock()
            health = collector_health(conn, now, threshold)
            strips = load_strips(conn, now, queries.DEVICE_LIMIT)
            summaries = identity_summaries(conn)
            roles = local_roles(conn)
        label, css = _health_view(health)
        context = {
            "devices": devices,
            "strips": strips,
            "summaries": summaries,
            "roles": roles,
            "declared": {key: describe(value) for key, value in summaries.items()},
            "health": health,
            "health_label": label,
            "health_class": css,
            "monitoring_enabled": settings.monitor.enabled,
            "follow": None if follower is None else follower.state,
        }
        return templates.TemplateResponse(request, "devices.html", context)

    @protected.get("/devices/{device_id}", response_class=HTMLResponse)
    def device_page(
        request: Request, device_id: int, window: Literal["24h", "7d"] = "24h"
    ) -> Response:
        with database() as conn:
            device = queries.get_device(conn, device_id)
            if device is None:
                raise HTTPException(status_code=404, detail="Appareil introuvable")
            observations = current_observations(conn, device_id)
            context = {
                "device": device,
                "identity": identity_summaries(conn, device_id).get(device_id, {}),
                "identity_rows": identity_rows(observations),
                "identity_at": max((row["retrieved_at"] for row in observations), default=""),
                "sightings": queries.device_sightings(conn, device_id),
                "events": queries.device_events(conn, device_id),
                "can_edit": device["merged_into"] is None,
                "csrf": csrf_for(device_id),
                "device_types": sorted(DEVICE_TYPES),
                "series": load_series(conn, device_id, clock(), window),
            }
        return templates.TemplateResponse(request, "device.html", context)

    @protected.post("/devices/{device_id}/edit")
    async def edit_device(request: Request, device_id: int) -> Response:
        origin = request.headers.get("origin")
        if origin is not None and origin != str(request.base_url).rstrip("/"):
            raise HTTPException(status_code=403, detail="Origine refusée")
        if request.headers.get("sec-fetch-site") == "cross-site":
            raise HTTPException(status_code=403, detail="Origine refusée")
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/x-www-form-urlencoded":
            raise HTTPException(status_code=415, detail="Formulaire attendu")
        body = await _read_limited(request, MAX_LOGIN_BYTES)
        if body is None:
            raise HTTPException(status_code=413, detail="Requête trop volumineuse")
        try:
            form = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=4)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Formulaire invalide") from exc
        if (
            not {"csrf", "alias", "device_type"}.issubset(form)
            or not set(form).issubset({"csrf", "alias", "device_type", "mark_known"})
            or any(len(values) != 1 for values in form.values())
            or ("mark_known" in form and form["mark_known"] != ["yes"])
        ):
            raise HTTPException(status_code=422, detail="Champs invalides")
        if not _matches(csrf_for(device_id), form["csrf"][0]):
            raise HTTPException(status_code=403, detail="Protection CSRF invalide")
        await run_in_threadpool(_save_device, settings, device_id, form)
        return RedirectResponse(f"/devices/{device_id}", status_code=303)

    @protected.get("/events", response_class=HTMLResponse)
    def events_page(request: Request) -> Response:
        with database() as conn:
            events = queries.recent_events(conn)
        return templates.TemplateResponse(request, "events.html", {"events": events})

    install_scan(
        protected,
        settings,
        templates,
        detect=network_detector,
        probes=scan_probes,
        follower=follower,
    )
    install_router_dashboard(protected, settings, templates)
    app.include_router(protected)
    return app
