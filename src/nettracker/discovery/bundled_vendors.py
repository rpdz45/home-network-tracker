"""Offline vendor names from the manufacturer list installed with Scapy.

Used only when no IEEE registry was downloaded. Nothing is copied into this repository.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from nettracker.db.repository import is_locally_administered, normalize_mac

_REGISTRAR = "IEEE Registration Authority"


def _load() -> Mapping[Any, Any]:
    try:
        from scapy.config import conf

        return dict(conf.manufdb.d)
    except (ImportError, OSError, AttributeError):
        return {}


def bundled_vendors(macs: Iterable[str], table: Mapping[Any, Any] | None = None) -> dict[str, str]:
    """Return ``{six hex digits: name}`` for these MACs, using the most precise allocation.

    Small allocations share their first six digits: a prefix claimed by two different
    companies in the same scan is dropped rather than guessed.
    """
    names = _load() if table is None else table
    found: dict[str, set[str]] = {}
    for raw in macs:
        mac = normalize_mac(raw).upper()
        if is_locally_administered(mac):
            continue
        entry = names.get(f"{mac[:13]}0/36") or names.get(f"{mac[:10]}0/28") or names.get(mac[:8])
        name = str(entry[1] if isinstance(entry, tuple) else entry or "").strip()
        if name and name != _REGISTRAR:
            found.setdefault(mac[:8].replace(":", ""), set()).add(name[:128])
    return {prefix: options.pop() for prefix, options in found.items() if len(options) == 1}
