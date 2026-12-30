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
from nettracker.discovery.autoscan import Probes, ScanReport, scan_network
from nettracker.discovery.network import (
    DetectedNetwork,
    NetworkDetectionError,
    detect_network,
)
from nettracker.monitor.follow import FollowState, NetworkFollower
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
MEASURE_STEP = ("measure", "Mesure des temps de réponse")

Detector = Callable[[], DetectedNetwork]


@dataclass(frozen=True)
class JobState:
    network: DetectedNetwork | None = None
    step: str = ""
    running: bool = False
    failed: bool = False
    report: ScanReport | None = None
    measured: FollowState | None = None
    started: float = 0.0
    finished_at: datetime | None = None


class ScanJob:
    """At most one scan at a time, in one background thread of this process."""

    def __init__(
        self, settings: Settings, probes: Probes | None, follower: NetworkFollower | None = None
    ) -> None:
        self._settings = settings
        self._probes = probes
        self._follower = follower
        self._lock = Lock()
        self._state = JobState()
        self._ended = float("-inf")

    @property
    def state(self) -> JobState:
        with self._lock:
            return self._state

    def start(self, network: DetectedNetwork) -> None:
        with self._lock:
            if self._state.running:
                raise HTTPException(429, "Un scan est déjà en cours")
            if monotonic() - self._ended < COOLDOWN_SECONDS:
                raise HTTPException(429, "Attendez quelques secondes entre deux scans")
            self._state = JobState(network, STEPS[0][0], running=True, started=monotonic())
        Thread(target=self._run, args=(network,), name="network-scan", daemon=True).start()

    def _progress(self, step: str) -> None:
        with self._lock:
            self._state = JobState(self._state.network, step, True, started=self._state.started)

    def _run(self, network: DetectedNetwork) -> None:
        report: ScanReport | None = None
        measured: FollowState | None = None
        try:
            conn = connect(self._settings.database_path)
            try:
                report = scan_network(
                    conn,
                    network,
                    known_devices=self._settings.known_devices,
                    probes=self._probes,
                    progress=self._progress,
                )
            finally:
                conn.close()
            if self._follower is not None and not self._follower.state.paused:
                self._progress(MEASURE_STEP[0])
                measured = self._follower.measure()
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
                    measured=measured,
                    finished_at=datetime.now(UTC),
                )


def install_scan(
    protected: APIRouter,
    settings: Settings,
    templates: Jinja2Templates,
    *,
    detect: Detector = detect_network,
    probes: Probes | None = None,
    follower: NetworkFollower | None = None,
) -> None:
    key = secrets.token_bytes(32)
    job = ScanJob(settings, probes, follower)

    def session(request: Request) -> str | None:
        value = getattr(request.state, "browser_session_id", None)
        return value if isinstance(value, str) else None

    def csrf(value: str) -> str:
        return hmac.digest(key, ("network-scan:" + value).encode(), "sha256").hex()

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
        follow = None if follower is None else follower.state
        steps = STEPS if follow is None or follow.paused else (*STEPS, MEASURE_STEP)
        return templates.TemplateResponse(
            request,
            "scan.html",
            {
                "network": network,
                "problem": problem,
                "state": state,
                "steps": steps,
                "follow": follow,
                "current": next(
                    (index for index, step in enumerate(steps) if step[0] == state.step), 0
                ),
                "can_run": session_id is not None,
                "csrf": csrf(session_id) if session_id else "",
                "monitored": network is not None
                and any(network.target.subnet_of(item) for item in settings.allowed_subnets),
            },
        )

    @protected.post(PREFIX)
    async def start(request: Request) -> Response:
        session_id = session(request)
        if session_id is None:
            raise HTTPException(403, "Connectez-vous dans un navigateur pour lancer un scan")
        form = await _form(request, {"csrf"})
        if not _matches(csrf(session_id), form["csrf"]):
            raise HTTPException(403, "Protection CSRF invalide")
        try:
            network = await run_in_threadpool(detect)
        except NetworkDetectionError:
            raise HTTPException(409, "Aucun réseau local n'est détecté") from None
        await run_in_threadpool(lambda: queries.open_readonly(settings.database_path).close())
        job.start(network)
        return RedirectResponse(PREFIX, status_code=303)

    @protected.post(PREFIX + "/suivi")
    async def follow(request: Request) -> Response:
        session_id = session(request)
        if session_id is None or follower is None:
            raise HTTPException(403, "Le suivi se règle depuis un navigateur connecté")
        form = await _form(request, {"csrf", "action"})
        if not _matches(csrf(session_id), form["csrf"]):
            raise HTTPException(403, "Protection CSRF invalide")
        if form["action"] not in ("pause", "resume"):
            raise HTTPException(422, "Action inconnue")
        follower.pause(form["action"] == "pause")
        return RedirectResponse(PREFIX, status_code=303)
