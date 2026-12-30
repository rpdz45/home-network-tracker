"""Configuration loading and validation.

The configuration lives in a TOML file. A few values (API token, database path, log level)
can be overridden with environment variables, optionally read from a ``.env`` file.
"""

import os
import tomllib
from collections.abc import Mapping
from ipaddress import IPv4Network, ip_address
from pathlib import Path
from typing import Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from nettracker.discovery.known import normalize_known_devices
from nettracker.errors import ConfigError

RFC1918_NETWORKS = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
)
MIN_PREFIX_LENGTH = 16
DEFAULT_CONFIG_NAME = "config.toml"
CONFIG_ENV_VAR = "NETTRACKER_CONFIG"
ENV_OVERRIDES: dict[str, tuple[str, ...]] = {
    "NETTRACKER_API_TOKEN": ("api", "token"),
    "NETTRACKER_DATABASE_PATH": ("database_path",),
    "NETTRACKER_LOG_LEVEL": ("log_level",),
    "NETTRACKER_DISCORD_WEBHOOK_URL": ("alerts", "discord", "webhook_url"),
}


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScanSettings(_Model):
    """Discovery settings. Passive mode (system ARP table) is the default."""

    mode: Literal["passive", "active"] = "passive"
    interval_seconds: int = Field(default=60, ge=10, le=86_400)
    mdns_enabled: bool = False
    mdns_timeout_seconds: float = Field(default=1.0, ge=0.1, le=5.0, allow_inf_nan=False)
    nmap_fallback: bool = False
    nmap_timeout_seconds: float = Field(default=30.0, ge=1, le=120, allow_inf_nan=False)


class MonitorSettings(_Model):
    """Ping settings. ``enabled`` only authorizes the separate monitoring commands."""

    enabled: bool = False
    # The dashboard measures the last scanned network by itself while it is open.
    follow_network: bool = True
    interval_seconds: int = Field(default=300, ge=60, le=3600)
    packets: int = Field(default=3, ge=1, le=5)
    timeout_seconds: float = Field(default=1.0, ge=0.1, le=5.0, allow_inf_nan=False)
    max_observation_age_seconds: int = Field(default=1800, ge=60, le=86_400)


class RetentionSettings(_Model):
    """Pruning of old ping samples. Deletion stays off until config and CLI both authorize it."""

    enabled: bool = False
    keep_days: int = Field(default=30, ge=1, le=3650)
    batch_size: int = Field(default=500, ge=1, le=5000)
    max_batches: int = Field(default=100, ge=1, le=1000)


class DiscoveryRetentionSettings(_Model):
    """Separate, strictly typed authorization for pruning discovery history."""

    enabled: bool = Field(default=False, strict=True)
    keep_days: int = Field(default=30, ge=1, le=3650, strict=True)
    batch_size: int = Field(default=500, ge=1, le=5000, strict=True)
    max_batches: int = Field(default=100, ge=1, le=1000, strict=True)


class HealthSettings(_Model):
    """Collector health: minutes without a successful scan before it is reported as stale."""

    stale_after_minutes: int = Field(default=15, ge=1, le=10_080)


DISCORD_WEBHOOK_HOSTS = frozenset(
    {"discord.com", "ptb.discord.com", "canary.discord.com", "discordapp.com"}
)


class DiscordSettings(_Model):
    """Discord webhook. The URL is a secret: set it in ``.env``, never in the TOML file."""

    webhook_url: SecretStr | None = None
    timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0, allow_inf_nan=False)

    @field_validator("webhook_url")
    @classmethod
    def check_webhook_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value():
            return None
        parsed = urlsplit(value.get_secret_value())
        # Refuse anything that is not a Discord webhook, so a typo or a hostile config cannot
        # make the tool post alert text (device names, MACs) to an arbitrary server.
        if (
            parsed.scheme != "https"
            or parsed.hostname not in DISCORD_WEBHOOK_HOSTS
            or not parsed.path.startswith("/api/webhooks/")
        ):
            raise ValueError("alerts.discord.webhook_url must be an https Discord webhook URL")
        return value


class AlertSettings(_Model):
    """Alert settings. Dry-run is the default: nothing is sent until it is turned off."""

    dry_run: bool = True
    cooldown_minutes: int = Field(default=30, ge=1, le=1440)
    max_events_per_run: int = Field(default=200, ge=1, le=1000)
    offline_after_minutes: int = Field(default=5, ge=0, le=1440)
    latency_high_ms: int = Field(default=200, ge=1, le=60_000)
    discord: DiscordSettings = Field(default_factory=DiscordSettings)


def is_loopback(host: str) -> bool:
    """Tell whether a host name or address can only be reached from this computer."""
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


class ApiSettings(_Model):
    """Dashboard settings: no login on this computer, a token as soon as it is exposed."""

    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65_535)
    token: SecretStr | None = None
    # Behind a reverse proxy, a loopback address is reachable from elsewhere: ask for the token.
    require_login: bool = False

    @property
    def login_required(self) -> bool:
        return self.require_login or not is_loopback(self.host)

    @model_validator(mode="after")
    def require_token_when_exposed(self) -> Self:
        has_token = self.token is not None and bool(self.token.get_secret_value())
        if not is_loopback(self.host) and not has_token:
            raise ValueError("api.token is required when api.host is not a loopback address")
        if self.require_login and not has_token:
            raise ValueError("api.token is required when api.require_login is true")
        return self


class Settings(_Model):
    """Validated application settings."""

    # Left out: the attached network is detected when a command needs it.
    allowed_subnets: list[IPv4Network] = Field(default_factory=list, min_length=1)
    known_devices: tuple[str, ...] = ()
    database_path: Path = Path("nettracker.db")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    scan: ScanSettings = Field(default_factory=ScanSettings)
    monitor: MonitorSettings = Field(default_factory=MonitorSettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    discovery_retention: DiscoveryRetentionSettings = Field(
        default_factory=DiscoveryRetentionSettings
    )
    health: HealthSettings = Field(default_factory=HealthSettings)
    alerts: AlertSettings = Field(default_factory=AlertSettings)
    api: ApiSettings = Field(default_factory=ApiSettings)

    @field_validator("known_devices")
    @classmethod
    def check_known_devices(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(normalize_known_devices(value)))

    @field_validator("log_level", mode="before")
    @classmethod
    def normalise_log_level(cls, value: object) -> object:
        return value.upper() if isinstance(value, str) else value

    @field_validator("allowed_subnets")
    @classmethod
    def check_subnets(cls, value: list[IPv4Network]) -> list[IPv4Network]:
        for network in value:
            if not any(network.subnet_of(private) for private in RFC1918_NETWORKS):
                raise ValueError(
                    f"{network} is not a private RFC 1918 range "
                    "(10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16)"
                )
            if network.prefixlen < MIN_PREFIX_LENGTH:
                raise ValueError(
                    f"{network} is too large: use a prefix of /{MIN_PREFIX_LENGTH} or longer"
                )
        return value


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse simple ``KEY=VALUE`` lines. Comments and blank lines are ignored."""
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def _apply_env(data: dict[str, Any], env: Mapping[str, str]) -> None:
    for name, path in ENV_OVERRIDES.items():
        value = env.get(name, "")
        if not value:
            continue
        target = data
        for part in path[:-1]:
            child = target.setdefault(part, {})
            if not isinstance(child, dict):
                raise ConfigError(f"'{part}' must be a table in the config file")
            target = child
        target[path[-1]] = value


def _format_errors(path: Path, exc: ValidationError) -> str:
    lines = [f"invalid configuration in {path}:"]
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        message = error["msg"].removeprefix("Value error, ")
        lines.append(f"  - {location}: {message}")
    return "\n".join(lines)


def load_settings(
    path: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    dotenv_path: Path | None = None,
) -> Settings:
    """Load and validate the configuration.

    Precedence for overridable values: real environment, then ``.env`` file, then TOML file.
    """
    env: dict[str, str] = {}
    if dotenv_path is not None and dotenv_path.is_file():
        try:
            env.update(parse_dotenv(dotenv_path.read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError) as exc:
            raise ConfigError(f"cannot read {dotenv_path}: {exc}") from exc
    env.update(os.environ if environ is None else environ)

    if path is not None:
        config_path = path
    elif env.get(CONFIG_ENV_VAR):
        config_path = Path(env[CONFIG_ENV_VAR])
    else:
        config_path = Path(DEFAULT_CONFIG_NAME)

    try:
        raw = config_path.read_bytes()
    except FileNotFoundError as exc:
        raise ConfigError(
            f"config file not found: {config_path} (copy config.example.toml to config.toml)"
        ) from exc
    except OSError as exc:
        raise ConfigError(f"cannot read {config_path}: {exc}") from exc

    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"invalid TOML in {config_path}: {exc}") from exc

    _apply_env(data, env)
    try:
        return Settings.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_errors(config_path, exc)) from exc
