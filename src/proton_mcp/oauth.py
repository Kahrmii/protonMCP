"""OAuth-2.1-Autorisierungsserver für genau einen Nutzer (dich).

Das MCP-SDK liefert Endpunkte, PKCE-Prüfung, Metadaten und Client-Authentifizierung.
Hier steckt, was das SDK bewusst offen lässt:
  * Speicherung von Clients, Codes und Tokens (Tokens nur als SHA-256-Hash)
  * Login-Seite mit Passwort + TOTP, Sperre nach Fehlversuchen
  * Regeln: nur erlaubte Redirect-URIs, Tokens nur für diesen Server (RFC 8707),
    Refresh-Token-Rotation mit Wiederverwendungs-Erkennung
"""

from __future__ import annotations

import html
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
                                      RefreshToken, RegistrationError, TokenError, construct_redirect_uri)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .config import Settings
from .security import TotpVerifier, token_hash, verify_password

log = logging.getLogger("proton_mcp.oauth")

SCOPE = "mail"
CODE_TTL = 300              # Autorisierungscode: 5 Minuten, einmal verwendbar
LOGIN_REQUEST_TTL = 600     # So lange ist eine Login-Seite gültig
MAX_CLIENTS = 20            # Registrierung ist öffentlich -> Speicher begrenzen
MAX_FAILURES = 5            # Fehlversuche ...
FAILURE_WINDOW = 900        # ... innerhalb von 15 Minuten -> Sperre
MAX_ATTEMPTS_PER_REQUEST = 3


@dataclass
class PendingLogin:
    client_id: str
    client_name: str
    params: AuthorizationParams
    scopes: list[str]
    expires_at: float
    attempts: int = 0


class _JsonStore:
    """Persistente Daten: registrierte Clients und Refresh-Tokens (gehasht). Atomar geschrieben."""

    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        try:
            self.data = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            self.data = {}
        self.data.setdefault("clients", {})
        self.data.setdefault("refresh", {})
        self.data.setdefault("revoked_families", {})

    def save(self) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data), encoding="utf-8")
            os.replace(tmp, self.path)


class PersonalOAuthProvider:
    def __init__(self, settings: Settings, clock=time.time):
        self.s = settings
        self.clock = clock
        self.issuer = settings.public_url
        self.resource = f"{settings.public_url}/mcp"
        self.store = _JsonStore(Path(settings.data_dir) / "oauth.json")
        self.totp = TotpVerifier(settings.oauth_totp_secret, clock=clock)
        # Kurzlebiges nur im Speicher: nach Neustart einfach neu einloggen bzw. Refresh nutzen.
        self.pending: dict[str, PendingLogin] = {}
        self.codes: dict[str, AuthorizationCode] = {}
        self.access: dict[str, dict] = {}        # hash -> {client_id, scopes, expires_at, family}
        self.failures: deque[float] = deque()
        # Erfolgreich abgeschlossene Login-Anfragen (kurz gemerkt): Schickt der Browser das Formular
        # ein zweites Mal ab (Enter + Klick), zeigen wir "erfolgreich" statt "abgelaufen".
        self.completed: dict[str, float] = {}

    # ---------- Clients (Dynamic Client Registration) ----------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        raw = self.store.data["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(raw) if raw else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        bad = [u for u in uris if u not in self.s.oauth_allowed_redirects]
        if not uris or bad:
            log.warning(json.dumps({"event": "registrierung_abgelehnt", "redirect_hosts": sorted({urlsplit(u).hostname or "?" for u in bad})}))
            raise RegistrationError("invalid_redirect_uri", "Redirect-URI ist auf diesem Server nicht erlaubt.")
        with self.store.lock:
            clients = self.store.data["clients"]
            clients[client_info.client_id] = client_info.model_dump(mode="json", exclude_none=True)
            if len(clients) > MAX_CLIENTS:  # älteste Registrierungen verwerfen
                oldest = sorted(clients, key=lambda c: clients[c].get("client_id_issued_at") or 0)
                for cid in oldest[:len(clients) - MAX_CLIENTS]:
                    del clients[cid]
            self.store.save()
        log.info(json.dumps({"event": "client_registriert", "client": client_info.client_id[:8],
                             "name": (client_info.client_name or "")[:40]}))

    # ---------- /authorize -> Login-Seite ----------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        # Erneut gegen die AKTUELLE Erlaubnisliste prüfen: Ein früher registrierter Client darf nicht
        # weiter funktionieren, nachdem seine Redirect-URI aus der Konfiguration entfernt wurde.
        if str(params.redirect_uri) not in self.s.oauth_allowed_redirects:
            raise AuthorizeError("unauthorized_client", "Redirect-URI ist auf diesem Server nicht (mehr) erlaubt.")
        if params.resource and params.resource.rstrip("/") != self.resource:
            raise AuthorizeError("invalid_target", "Tokens werden nur für diesen MCP-Server ausgestellt.")
        scopes = params.scopes or (client.scope.split() if client.scope else [SCOPE])
        if set(scopes) - {SCOPE}:
            raise AuthorizeError("invalid_scope", f"Erlaubt ist nur der Scope '{SCOPE}'.")
        self._cleanup()
        request_id = secrets.token_urlsafe(32)
        self.pending[request_id] = PendingLogin(client.client_id, client.client_name or "Unbekannter Client",
                                                params, scopes, self.clock() + LOGIN_REQUEST_TTL)
        return f"{self.issuer}/login?req={request_id}"

    def is_locked(self) -> bool:
        now = self.clock()
        while self.failures and now - self.failures[0] > FAILURE_WINDOW:
            self.failures.popleft()
        return len(self.failures) >= MAX_FAILURES

    def complete_login(self, request_id: str, password: str, code: str) -> tuple[str | None, str | None]:
        """Prüft Passwort + TOTP. Rückgabe: (Redirect-URL, None) bei Erfolg, sonst (None, Fehlermeldung)."""
        self._cleanup()
        pending = self.pending.get(request_id)
        if pending is None:
            return None, "Diese Anmeldeseite ist abgelaufen. Bitte die Verbindung in Claude neu starten."
        if self.is_locked():
            log.warning(json.dumps({"event": "login_gesperrt"}))
            return None, "Zu viele Fehlversuche. Bitte 15 Minuten warten."
        # Beide Prüfungen immer ausführen: Die Antwort verrät nicht, welcher Faktor falsch war.
        password_ok = verify_password(password, self.s.oauth_password_hash)
        totp_ok = self.totp.verify(code) if password_ok else False
        if not (password_ok and totp_ok):
            self.failures.append(self.clock())
            pending.attempts += 1
            if pending.attempts >= MAX_ATTEMPTS_PER_REQUEST:
                del self.pending[request_id]
            log.warning(json.dumps({"event": "login_fehlgeschlagen", "fehlversuche": len(self.failures)}))
            return None, "Passwort oder Code falsch."
        del self.pending[request_id]
        self.completed[request_id] = self.clock() + 120
        auth_code = secrets.token_urlsafe(32)   # 256 Bit
        p = pending.params
        self.codes[auth_code] = AuthorizationCode(
            code=auth_code, scopes=pending.scopes, expires_at=self.clock() + CODE_TTL, client_id=pending.client_id,
            code_challenge=p.code_challenge, redirect_uri=p.redirect_uri,
            redirect_uri_provided_explicitly=p.redirect_uri_provided_explicitly, resource=self.resource, subject="owner")
        log.info(json.dumps({"event": "login_ok", "client": pending.client_id[:8]}))
        return construct_redirect_uri(str(p.redirect_uri), code=auth_code, state=p.state), None

    def was_completed(self, request_id: str) -> bool:
        self._cleanup()
        return request_id in self.completed

    def pending_info(self, request_id: str) -> PendingLogin | None:
        self._cleanup()
        return self.pending.get(request_id)

    # ---------- Codes & Tokens ----------

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
        code = self.codes.get(authorization_code)
        return code if code and code.client_id == client.client_id else None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull, authorization_code) -> OAuthToken:
        if self.codes.pop(authorization_code.code, None) is None:   # einmalig verwendbar
            raise TokenError("invalid_grant", "Code wurde bereits verwendet.")
        return self._issue(client.client_id, authorization_code.scopes, family=secrets.token_hex(8))

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str):
        with self.store.lock:
            rec = self.store.data["refresh"].get(token_hash(refresh_token))
            if rec is None or rec["client_id"] != client.client_id:
                return None
            if rec["family"] in self.store.data["revoked_families"]:
                return None
            if rec.get("used"):
                # Ein bereits rotierter Refresh-Token taucht wieder auf -> vermutlich gestohlen.
                # Ganze Token-Familie sperren (Dieb UND legitimer Client müssen sich neu anmelden).
                self._revoke_family(rec["family"])
                log.warning(json.dumps({"event": "refresh_wiederverwendet_familie_gesperrt", "client": client.client_id[:8]}))
                return None
            return RefreshToken(token=refresh_token, client_id=rec["client_id"], scopes=rec["scopes"],
                                expires_at=rec["expires_at"], resource=self.resource, subject="owner")

    async def exchange_refresh_token(self, client: OAuthClientInformationFull, refresh_token, scopes: list[str]) -> OAuthToken:
        with self.store.lock:
            rec = self.store.data["refresh"].get(token_hash(refresh_token.token))
            if rec is None or rec.get("used"):
                raise TokenError("invalid_grant", "Refresh-Token ungültig.")
            rec["used"] = True                    # Rotation: alter Token ist ab jetzt verbraucht
            granted = [s for s in (scopes or refresh_token.scopes) if s in refresh_token.scopes]
            return self._issue(client.client_id, granted, family=rec["family"])

    async def load_access_token(self, token: str) -> AccessToken | None:
        rec = self.access.get(token_hash(token))
        if rec is None or rec["expires_at"] < self.clock():
            return None
        if rec["family"] in self.store.data["revoked_families"]:
            return None
        return AccessToken(token=token, client_id=rec["client_id"], scopes=rec["scopes"],
                           expires_at=rec["expires_at"], resource=self.resource, subject="owner")

    async def revoke_token(self, token) -> None:
        h = token_hash(token.token)
        family = (self.access.get(h) or self.store.data["refresh"].get(h) or {}).get("family")
        if family:
            self._revoke_family(family)
            log.info(json.dumps({"event": "token_widerrufen"}))

    # ---------- intern ----------

    def _issue(self, client_id: str, scopes: list[str], family: str) -> OAuthToken:
        now = int(self.clock())
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(48)
        self.access[token_hash(access_token)] = {"client_id": client_id, "scopes": scopes,
                                                 "expires_at": now + self.s.access_token_ttl, "family": family}
        with self.store.lock:
            self.store.data["refresh"][token_hash(refresh_token)] = {
                "client_id": client_id, "scopes": scopes, "expires_at": now + self.s.refresh_token_ttl, "family": family}
            self._prune_refresh(now)
            self.store.save()
        return OAuthToken(access_token=access_token, expires_in=self.s.access_token_ttl, scope=" ".join(scopes),
                          refresh_token=refresh_token)

    def _revoke_family(self, family: str) -> None:
        with self.store.lock:
            self.store.data["revoked_families"][family] = int(self.clock())
            self.store.data["refresh"] = {h: r for h, r in self.store.data["refresh"].items() if r["family"] != family}
            self.store.save()
        self.access = {h: r for h, r in self.access.items() if r["family"] != family}

    def _prune_refresh(self, now: int) -> None:
        refresh = self.store.data["refresh"]
        for h in [h for h, r in refresh.items() if r["expires_at"] < now]:
            del refresh[h]
        cutoff = now - self.s.refresh_token_ttl
        revoked = self.store.data["revoked_families"]
        for f in [f for f, ts in revoked.items() if ts < cutoff]:
            del revoked[f]

    def _cleanup(self) -> None:
        now = self.clock()
        for rid in [r for r, p in self.pending.items() if p.expires_at < now]:
            del self.pending[rid]
        for rid in [r for r, exp in self.completed.items() if exp < now]:
            del self.completed[rid]
        for c in [c for c, v in self.codes.items() if v.expires_at < now]:
            del self.codes[c]
        for h in [h for h, v in self.access.items() if v["expires_at"] < now]:
            del self.access[h]


# ---------- Login-Seite ----------

def login_page(info: PendingLogin, request_id: str, error: str | None = None) -> str:
    redirect_host = urlsplit(str(info.params.redirect_uri)).hostname or "?"
    error_html = f'<p class="error" role="alert">{html.escape(error)}</p>' if error else ""
    return f"""<!doctype html>
<html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proton Mail MCP – Anmeldung</title>
<style>
:root {{ color-scheme: light dark; --bg:#f6f6f8; --card:#fff; --text:#1c1b22; --muted:#5b5966; --accent:#6d4aff; --err:#c3262f; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#16141c; --card:#221f2b; --text:#efeef5; --muted:#a9a6b8; --accent:#8b70ff; --err:#ff6b74; }} }}
body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text);
       font:16px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }}
main {{ width:min(380px, calc(100vw - 32px)); background:var(--card); border-radius:14px; padding:28px; box-shadow:0 6px 30px #0002; }}
h1 {{ font-size:1.25rem; margin:0 0 4px; }} p {{ margin:0 0 16px; color:var(--muted); font-size:.92rem; }}
label {{ display:block; font-size:.85rem; margin:14px 0 6px; }}
input {{ width:100%; box-sizing:border-box; padding:12px; border-radius:10px; border:1px solid #8884; background:transparent; color:inherit; font-size:1rem; }}
button {{ width:100%; margin-top:20px; padding:12px; border:0; border-radius:10px; background:var(--accent); color:#fff; font-size:1rem; font-weight:600; cursor:pointer; }}
.error {{ color:var(--err); font-weight:600; }} .client {{ color:var(--text); font-weight:600; }}
</style></head><body><main>
<h1>Zugriff auf Proton Mail erlauben</h1>
<p><span class="client">{html.escape(info.client_name)}</span> möchte auf dein Postfach zugreifen.<br>
Rückleitung an: <span class="client">{html.escape(redirect_host)}</span></p>
{error_html}
<form method="post" action="/login" autocomplete="off">
<input type="hidden" name="req" value="{html.escape(request_id)}">
<label for="pw">Passwort</label><input id="pw" name="password" type="password" required autofocus autocomplete="current-password">
<label for="otp">Code aus der Authenticator-App</label>
<input id="otp" name="code" inputmode="numeric" pattern="[0-9 ]{{6,7}}" maxlength="7" required autocomplete="one-time-code">
<button type="submit">Erlauben</button>
</form></main></body></html>"""


def security_headers(allowed_redirects: list[str]) -> dict[str, str]:
    # form-action muss auch das Redirect-Ziel enthalten: Browser wenden es auf die Weiterleitung nach dem POST an.
    origins = " ".join(sorted({f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in allowed_redirects}))
    return {
        "Content-Security-Policy": f"default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {origins}; "
                                   "frame-ancestors 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY",           # Schutz gegen Clickjacking
        "Referrer-Policy": "no-referrer",    # Login-URL (mit req-ID) nicht weitergeben
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
