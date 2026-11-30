"""Konfiguration aus Umgebungsvariablen bzw. Docker Secrets."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping


class ConfigError(Exception):
    pass


def _read_secret(env: Mapping[str, str], name: str) -> str:
    """Liest NAME_FILE (Docker Secret) bevorzugt, sonst NAME."""
    file_path = env.get(f"{name}_FILE")
    if file_path:
        return Path(file_path).read_text(encoding="utf-8").strip()
    return env.get(name, "").strip()


def _bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "ja", "on"}


@dataclass(frozen=True)
class Settings:
    bridge_host: str
    bridge_imap_port: int
    bridge_smtp_port: int
    bridge_user: str
    bridge_password: str = field(repr=False)
    bridge_cert_sha256: str
    send_enabled: bool
    max_body_chars: int
    rate_limit_per_minute: int
    http_host: str
    http_port: int
    allowed_hosts: list[str]
    # Schutz beim Senden (gegen Datenabfluss z. B. durch Prompt Injection)
    send_only_known_recipients: bool = True
    send_limit_per_hour: int = 10
    max_recipients: int = 5
    # Ablage für kleinen Zustand (Thread-Header von Antwort-Entwürfen); im Container ein Volume
    data_dir: str = "data"
    # --- Anhänge (nur für Entwürfe) ---
    attachment_dir: str = ""                # leer = Funktion aus
    max_attachments: int = 10
    max_attachment_bytes: int = 20 * 1024 * 1024
    max_attachments_total_bytes: int = 25 * 1024 * 1024   # Proton-Limit pro Mail
    # Nur an diese Adressen dürfen Entwürfe MIT Anhang gesendet werden (leer = niemals)
    attachment_send_allowlist: list[str] = field(default_factory=list)
    # --- OAuth ---
    # Öffentliche Basis-URL, unter der claude.ai den Server erreicht (z. B. https://pc.tailnet.ts.net)
    public_url: str = ""
    oauth_password_hash: str = field(default="", repr=False)
    oauth_totp_secret: str = field(default="", repr=False)
    access_token_ttl: int = 3600            # 1 Stunde
    refresh_token_ttl: int = 30 * 86400     # 30 Tage
    oauth_allowed_redirects: list[str] = field(default_factory=lambda: list(DEFAULT_REDIRECTS))
    auth_disabled: bool = False             # nur für lokale Tests – main() verweigert das bei nicht-lokalem Host

    @property
    def auth_configured(self) -> bool:
        return bool(self.public_url and self.oauth_password_hash and self.oauth_totp_secret)


# Redirect-URIs, die sich per Dynamic Client Registration registrieren dürfen.
DEFAULT_REDIRECTS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)


def normalize_fingerprint(value: str) -> str:
    return value.replace(":", "").replace(" ", "").lower()


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    settings = Settings(
        bridge_host=env.get("BRIDGE_HOST", "127.0.0.1"),
        bridge_imap_port=int(env.get("BRIDGE_IMAP_PORT", "1143")),
        bridge_smtp_port=int(env.get("BRIDGE_SMTP_PORT", "1025")),
        bridge_user=env.get("BRIDGE_USER", "").strip(),
        bridge_password=_read_secret(env, "BRIDGE_PASSWORD"),
        bridge_cert_sha256=normalize_fingerprint(env.get("BRIDGE_CERT_SHA256", "")),
        send_enabled=_bool(env.get("SEND_ENABLED", "false")),
        max_body_chars=int(env.get("MAX_BODY_CHARS", "4000")),
        rate_limit_per_minute=int(env.get("RATE_LIMIT_PER_MINUTE", "30")),
        http_host=env.get("HTTP_HOST", "127.0.0.1"),
        http_port=int(env.get("HTTP_PORT", "8765")),
        allowed_hosts=[h.strip() for h in env.get("ALLOWED_HOSTS", "127.0.0.1:*,localhost:*").split(",") if h.strip()],
        send_only_known_recipients=_bool(env.get("SEND_ONLY_KNOWN_RECIPIENTS", "true")),
        send_limit_per_hour=int(env.get("SEND_LIMIT_PER_HOUR", "10")),
        max_recipients=int(env.get("MAX_RECIPIENTS", "5")),
        data_dir=env.get("DATA_DIR", "data"),
        attachment_dir=env.get("ATTACHMENT_DIR", "").strip(),
        max_attachments=int(env.get("MAX_ATTACHMENTS", "10")),
        max_attachment_bytes=int(float(env.get("MAX_ATTACHMENT_MB", "20")) * 1024 * 1024),
        max_attachments_total_bytes=int(float(env.get("MAX_ATTACHMENTS_TOTAL_MB", "25")) * 1024 * 1024),
        attachment_send_allowlist=[a.strip().lower() for a in env.get("ATTACHMENT_SEND_ALLOWLIST", "").split(",") if a.strip()],
        public_url=env.get("PUBLIC_URL", "").strip().rstrip("/"),
        oauth_password_hash=_read_secret(env, "OAUTH_PASSWORD_HASH"),
        oauth_totp_secret=_read_secret(env, "OAUTH_TOTP_SECRET"),
        access_token_ttl=int(env.get("ACCESS_TOKEN_TTL", "3600")),
        refresh_token_ttl=int(env.get("REFRESH_TOKEN_TTL", str(30 * 86400))),
        oauth_allowed_redirects=[u.strip() for u in env.get("OAUTH_ALLOWED_REDIRECTS", ",".join(DEFAULT_REDIRECTS)).split(",") if u.strip()],
        auth_disabled=_bool(env.get("AUTH_DISABLED", "false")),
    )
    missing = [n for n, v in [("BRIDGE_USER", settings.bridge_user),
                              ("BRIDGE_PASSWORD", settings.bridge_password),
                              ("BRIDGE_CERT_SHA256", settings.bridge_cert_sha256)] if not v]
    if missing:
        raise ConfigError(f"Fehlende Konfiguration: {', '.join(missing)} (siehe .env.example)")
    return settings
