"""Explicit scan of the detected network from the dashboard; opening a page sends nothing."""

import hmac
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from threading import Lock, Thread
from time import monotonic

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from nettracker.config import Settings
from nettracker.db import connect
from nettracker.db.approved_networks import is_approved
from nettracker.discovery.autoscan import Probes, ScanReport, scan_network
from nettracker.discovery.network import (
    DetectedNetwork,
    NetworkDetectionError,
    detect_network,
)
from nettracker.web import queries
from nettracker.web.browser_auth import _form, _matches

logger = logging.getLogger(__name__)
PREFIX = "/scan"
COOLDOWN_SECONDS = 5.0
STEPS = (
    ("sweep", "Recherche des appareils"),
    ("identify", "Lecture de ce qu'ils annoncent"),
    ("save", "Enregistrement"),
)

Detector = Callable[[], DetectedNetwork]


@dataclass(frozen=True)
class JobState:
    network: DetectedNetwork | None = None
    step: str = ""
    running: bool = False
    failed: bool = False
    report: ScanReport | None = None
    started: float = 0.0
    finished_at: datetime | None = None


class ScanJob:
    """At most one scan at a time, in one background thread of this process."""

    def __init__(self, settings: Settings, probes: Probes | None) -> None:
        self._settings = settings
        self._probes = probes
        self._lock = Lock()
        self._state = JobState()
        self._ended = float("-inf")

    @property
    def state(self) -> JobState:
        with self._lock:
            return self._state

    def start(self, network: DetectedNetwork, confirmed: bool) -> None:
        with self._lock:
            if self._state.running:
                raise HTTPException(429, "Un scan est déjà en cours")
            if monotonic() - self._ended < COOLDOWN_SECONDS:
                raise HTTPException(429, "Attendez quelques secondes entre deux scans")
            self._state = JobState(network, STEPS[0][0], running=True, started=monotonic())
        Thread(
            target=self._run, args=(network, confirmed), name="network-scan", daemon=True
        ).start()

    def _progress(self, step: str) -> None:
        with self._lock:
            self._state = JobState(self._state.network, step, True, started=self._state.started)

    def _run(self, network: DetectedNetwork, confirmed: bool) -> None:
        report: ScanReport | None = None
        try:
            conn = connect(self._settings.database_path)
            try:
                report = scan_network(
                    conn,
                    network,
                    confirmed=confirmed,
                    known_devices=self._settings.known_devices,
                    probes=self._probes,
                    progress=self._progress,
                )
            finally:
                conn.close()
        except Exception as exc:
            # The thread must always publish an end state, or the page would wait forever.
            logger.warning("dashboard scan failed: %s", type(exc).__name__)
        finally:
            with self._lock:
                self._ended = monotonic()
                self._state = JobState(
                    network,
                    failed=report is None,
                    report=report,
                    finished_at=datetime.now(UTC),
                )


def install_scan(
    protected: APIRouter,
    settings: Settings,
    templates: Jinja2Templates,
    *,
    detect: Detector = detect_network,
    probes: Probes | None = None,
) -> None:
    key = secrets.token_bytes(32)
    job = ScanJob(settings, probes)

    def session(request: Request) -> str | None:
        value = getattr(request.state, "browser_session_id", None)
        if (
            settings.api.token is None
            or not settings.api.token.get_secret_value()
            or request.headers.get("authorization") is not None
            or not isinstance(value, str)
        ):
            return None
        return value or None

    def csrf(value: str) -> str:
        return hmac.digest(key, ("network-scan:" + value).encode(), "sha256").hex()

    def approved(network: DetectedNetwork) -> bool:
        conn = queries.open_readonly(settings.database_path)
        try:
            return is_approved(conn, str(network.cidr), network.gateway_mac)
        finally:
            conn.close()

    @protected.get(PREFIX)
    def page(request: Request) -> HTMLResponse:
        state = job.state
        network = state.network if state.running else None
        problem = None
        if network is None:
            try:
                network = detect()
            except NetworkDetectionError as exc:
                problem = "vpn" if "VPN" in str(exc) else "none"
        session_id = session(request)
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "network": network,
                "problem": problem,
                "state": state,
                "steps": STEPS,
                "current": next(
                    (index for index, step in enumerate(STEPS) if step[0] == state.step), 0
                ),
                "approved": network is not None and approved(network),
                "can_run": session_id is not None,
                "has_token": settings.api.token is not None,
                "csrf": csrf(session_id) if session_id else "",
                "monitored": network is not None
                and any(network.target.subnet_of(item) for item in settings.allowed_subnets),
            },
        )

    @protected.post(PREFIX)
    async def start(request: Request) -> Response:
        session_id = session(request)
        if session_id is None:
            raise HTTPException(403, "Connectez-vous avec le jeton pour lancer un scan")
        form = await _form(request, {"csrf", "network", "consent"})
        if not _matches(csrf(session_id), form["csrf"]):
            raise HTTPException(403, "Protection CSRF invalide")
        try:
            network = await run_in_threadpool(detect)
        except NetworkDetectionError:
            raise HTTPException(409, "Aucun réseau local n'est détecté") from None
        # The computer may have joined another network since the page was opened.
        if not network.matches(form["network"]):
            raise HTTPException(409, "Le réseau a changé depuis l'ouverture de la page")
        confirmed = form["consent"] == "yes"
        if not confirmed and not await run_in_threadpool(approved, network):
            raise HTTPException(422, "Confirmez que ce réseau est le vôtre")
        await run_in_threadpool(lambda: queries.open_readonly(settings.database_path).close())
        job.start(network, confirmed)
        return RedirectResponse(PREFIX, status_code=303)
