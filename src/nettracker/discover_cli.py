"""``nettracker discover``: detect the attached network, ask once, scan and identify."""

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from nettracker.config import Settings, load_settings
from nettracker.db import connect, migrate
from nettracker.db.approved_networks import is_approved
from nettracker.db.network_identity import describe, identity_summaries
from nettracker.discovery.autoscan import Probes, ScanReport, scan_network
from nettracker.discovery.network import DetectedNetwork, detect_network
from nettracker.errors import ConfigError, NetTrackerError

STEPS = {
    "sweep": "Looking for devices (about 12 seconds)...",
    "identify": "Asking devices what they are...",
    "save": "Saving results...",
}
_YES = {"y", "yes", "o", "oui"}


def _describe_network(network: DetectedNetwork) -> None:
    print(f"Network detected: {network.cidr} on {network.interface}")
    print(f"  this computer: {network.address}")
    print(f"  gateway:       {network.gateway} ({network.gateway_mac or 'MAC not known yet'})")
    if network.target != network.cidr:
        print(f"  scanned part:  {network.target} (256 addresses at most)")


def _ask(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in _YES
    except EOFError:
        return False


def _print_inventory(settings: Settings, report: ScanReport, network: DetectedNetwork) -> None:
    from nettracker.web.queries import list_devices

    conn = connect(settings.database_path)
    try:
        summaries = identity_summaries(conn)
        rows = [row for row in list_devices(conn) if row["ip"] is not None]
    finally:
        conn.close()
    lines = [("IP", "NAME", "DECLARED BRAND AND MODEL", "NETWORK VENDOR", "MAC")]
    for row in sorted(rows, key=lambda row: tuple(int(part) for part in row["ip"].split("."))):
        summary = summaries.get(row["id"], {})
        name = row["alias"] or summary.get("friendly_name") or row["hostname"] or "-"
        vendor = row["vendor"] or ("private MAC" if row["is_randomized_mac"] else "-")
        lines.append((row["ip"], name, describe(summary) or "-", vendor, row["mac"]))
    widths = [min(34, max(len(line[column]) for line in lines)) for column in range(5)]
    print()
    for line in lines:
        cells = (value[:width].ljust(width) for value, width in zip(line, widths, strict=True))
        print("  ".join(cells).rstrip())
    print()
    print(
        f"{report.devices} device(s) answered on {network.target}, {report.new_devices} new, "
        f"{report.identified} with identity details. The table also lists earlier devices."
    )
    if report.failed_sources:
        print(f"Unavailable sources: {', '.join(report.failed_sources)}")


def main(
    argv: Sequence[str] | None = None,
    *,
    detect: Callable[[], DetectedNetwork] = detect_network,
    ask: Callable[[str], bool] = _ask,
    probes: Probes | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="nettracker discover",
        description="Detect the attached private network, then find and identify its devices. "
        "Sends packets on that network only, after confirmation. No router account needed.",
    )
    parser.add_argument("-c", "--config", type=Path)
    parser.add_argument("--detect-only", action="store_true", help="show the network and stop")
    parser.add_argument("--yes", action="store_true", help="confirm that this network is yours")
    args = parser.parse_args(argv)
    http_logger = logging.getLogger("httpx")
    previous_level = http_logger.level
    try:
        settings = load_settings(args.config, dotenv_path=Path(".env"))
        logging.basicConfig(
            level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s"
        )
        http_logger.setLevel(logging.WARNING)
        network = detect()
        _describe_network(network)
        if args.detect_only:
            return 0
        conn = connect(settings.database_path)
        try:
            migrate(conn)
            confirmed = args.yes
            if not confirmed and not is_approved(conn, str(network.cidr), network.gateway_mac):
                if not ask("Is this your own network, and may it be scanned? [y/N] "):
                    raise ConfigError("scan cancelled: nothing was sent")
                confirmed = True
            report = scan_network(
                conn,
                network,
                confirmed=confirmed,
                known_devices=settings.known_devices,
                probes=probes,
                progress=lambda step: print(STEPS[step], flush=True),
            )
        finally:
            conn.close()
        _print_inventory(settings, report, network)
        if not any(network.target.subnet_of(allowed) for allowed in settings.allowed_subnets):
            print(f'Ping monitoring needs allowed_subnets = ["{network.target}"] in config.toml')
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except NetTrackerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        http_logger.setLevel(previous_level)
    return 0
