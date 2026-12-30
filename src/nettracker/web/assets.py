"""Local static files and response headers shared by every dashboard page."""

import mimetypes
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

STATIC_DIR = Path(__file__).parent / "static"
STATIC_PREFIX = "/static/"
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
        "img-src 'self'; connect-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    # "no-referrer" makes browsers send "Origin: null" on same-origin form posts,
    # which the origin checks then refuse. Nothing is sent to other origins.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def install_static_files(app: FastAPI) -> None:
    """Serve packaged assets without authentication; they hold no household data."""
    # The Windows registry may map .js to text/plain, which nosniff then blocks.
    mimetypes.add_type("text/javascript", ".js")
    mimetypes.add_type("text/css", ".css")
    mimetypes.add_type("font/woff2", ".woff2")
    mimetypes.add_type("image/svg+xml", ".svg")
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def headers_for(path: str) -> dict[str, str]:
    """Static files may be stored but are revalidated; pages are never stored."""
    if path.startswith(STATIC_PREFIX):
        return {**SECURITY_HEADERS, "Cache-Control": "no-cache"}
    return SECURITY_HEADERS
