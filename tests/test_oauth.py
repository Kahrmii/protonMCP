"""Kompletter OAuth-2.1-Flow gegen die echte ASGI-App (ohne Netzwerk, ohne Bridge)."""
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from starlette.testclient import TestClient

from proton_mcp.config import load_settings
from proton_mcp.security import TotpVerifier, hash_password, totp_at, verify_password
from proton_mcp.server import build_app, check_startup_safety

BASE = "http://127.0.0.1:8765"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
PASSWORD = "ein-langes-test-passwort"
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
PW_HASH = hash_password(PASSWORD)


# ---------- Bausteine ----------

def test_totp_rfc6238_vector():
    # RFC 6238, Anhang B: Secret "12345678901234567890", T=59s -> Zähler 1 -> 94287082 (8 Stellen, SHA1)
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp_at(secret, 59 // 30, digits=8) == "94287082"
    assert totp_at(secret, 1111111109 // 30, digits=8) == "07081804"


def test_totp_window_and_replay():
    now = [1_700_000_000.0]
    v = TotpVerifier(SECRET, clock=lambda: now[0])
    counter = int(now[0] // 30)
    assert v.verify(totp_at(SECRET, counter))
    assert not v.verify(totp_at(SECRET, counter))          # derselbe Code ein zweites Mal
    assert v.verify(totp_at(SECRET, counter + 1))          # nächstes Fenster (Uhr-Toleranz)
    assert not v.verify(totp_at(SECRET, counter + 5))      # zu weit in der Zukunft
    assert not v.verify("12345") and not v.verify("abcdef")


def test_password_hash():
    assert verify_password(PASSWORD, PW_HASH)
    assert not verify_password("falsch", PW_HASH)
    assert not verify_password(PASSWORD, "kaputt")
    assert PW_HASH != hash_password(PASSWORD)  # Salt


def test_startup_safety():
    base = {"BRIDGE_USER": "u@pm.me", "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00"}
    with pytest.raises(SystemExit, match="nicht eingerichtet"):
        check_startup_safety(load_settings(base))
    with pytest.raises(SystemExit, match="nur mit HTTP_HOST"):
        check_startup_safety(load_settings({**base, "AUTH_DISABLED": "true", "HTTP_HOST": "0.0.0.0"}))
    with pytest.raises(SystemExit, match="https"):
        check_startup_safety(load_settings({**base, "HTTP_HOST": "0.0.0.0", "PUBLIC_URL": "http://x.example",
                                            "OAUTH_PASSWORD_HASH": PW_HASH, "OAUTH_TOTP_SECRET": SECRET}))
    check_startup_safety(load_settings({**base, "AUTH_DISABLED": "true"}))  # lokal erlaubt
    # Im Container: lauscht auf 0.0.0.0, aber nur lokal veröffentlicht -> http://127.0.0.1 ist ok
    check_startup_safety(load_settings({**base, "HTTP_HOST": "0.0.0.0", "PUBLIC_URL": "http://127.0.0.1:8765",
                                        "OAUTH_PASSWORD_HASH": PW_HASH, "OAUTH_TOTP_SECRET": SECRET}))


# ---------- Flow ----------

@pytest.fixture
def client(tmp_path):
    settings = load_settings({"BRIDGE_USER": "u@pm.me", "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00",
                              "PUBLIC_URL": BASE, "OAUTH_PASSWORD_HASH": PW_HASH, "OAUTH_TOTP_SECRET": SECRET,
                              "DATA_DIR": str(tmp_path)})
    with TestClient(build_app(settings), base_url=BASE, follow_redirects=False) as c:
        yield c


def current_code(offset: int = 0) -> str:
    return totp_at(SECRET, int(time.time() // 30) + offset)


def register(c):
    r = c.post("/register", json={"redirect_uris": [CALLBACK], "client_name": "Claude",
                                  "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                                  "token_endpoint_auth_method": "client_secret_post"})
    assert r.status_code == 201, r.text
    return r.json()


def start_authorize(c, reg, resource=f"{BASE}/mcp"):
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    params = {"response_type": "code", "client_id": reg["client_id"], "redirect_uri": CALLBACK, "state": "xyz",
              "code_challenge": challenge, "code_challenge_method": "S256", "resource": resource}
    r = c.get("/authorize", params=params)
    return r, verifier


def login(c, location, password=PASSWORD, code=None):
    req = parse_qs(urlsplit(location).query)["req"][0]
    return c.post("/login", data={"req": req, "password": password, "code": code or current_code()})


def full_login(c):
    reg = register(c)
    r, verifier = start_authorize(c, reg)
    r = login(c, r.headers["location"])
    assert r.status_code == 302, r.text
    q = parse_qs(urlsplit(r.headers["location"]).query)
    tok = c.post("/token", data={"grant_type": "authorization_code", "code": q["code"][0], "redirect_uri": CALLBACK,
                                 "code_verifier": verifier, "client_id": reg["client_id"],
                                 "client_secret": reg["client_secret"], "resource": f"{BASE}/mcp"})
    assert tok.status_code == 200, tok.text
    return reg, tok.json(), q


def mcp_init(c, token):
    return c.post("/mcp", headers={"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"},
                  json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})


def test_metadata_endpoints(client):
    as_meta = client.get("/.well-known/oauth-authorization-server").json()
    assert as_meta["registration_endpoint"] == f"{BASE}/register"
    assert as_meta["code_challenge_methods_supported"] == ["S256"]
    for path in ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"]:
        pr = client.get(path).json()
        assert pr["resource"] == f"{BASE}/mcp" and pr["authorization_servers"] == [BASE]


def test_mcp_requires_token(client):
    r = mcp_init(client, "falsch")
    assert r.status_code == 401
    assert "resource_metadata" in r.headers.get("www-authenticate", "")


def test_registration_rejects_foreign_redirect(client):
    r = client.post("/register", json={"redirect_uris": ["https://evil.example/cb"], "grant_types": ["authorization_code"]})
    assert r.status_code == 400 and "redirect" in r.text.lower()


def test_happy_path_and_token_use(client):
    reg, tokens, q = full_login(client)
    assert q["state"] == ["xyz"]
    assert tokens["expires_in"] == 3600 and tokens["refresh_token"]
    assert mcp_init(client, tokens["access_token"]).status_code == 200


def test_login_page_headers_and_generic_error(client):
    reg = register(client)
    r, _ = start_authorize(client, reg)
    assert r.status_code == 302 and "/login?req=" in r.headers["location"]
    page = client.get(urlsplit(r.headers["location"]).path + "?" + urlsplit(r.headers["location"]).query)
    assert page.status_code == 200 and "Claude" in page.text
    csp = page.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "https://claude.ai" in csp
    assert page.headers["x-frame-options"] == "DENY"
    bad = login(client, r.headers["location"], password="falsch")
    assert bad.status_code == 401 and "Passwort oder Code falsch" in bad.text


def test_double_submit_after_success_shows_success(client):
    reg = register(client)
    r, _ = start_authorize(client, reg)
    code = current_code()
    first = login(client, r.headers["location"], code=code)
    assert first.status_code == 302
    second = login(client, r.headers["location"], code=code)  # Enter + Klick: zweiter POST
    assert second.status_code == 200 and "Anmeldung erfolgreich" in second.text
    assert "code=" not in second.text  # kein zweiter Autorisierungscode


def test_code_is_single_use(client):
    reg = register(client)
    r, verifier = start_authorize(client, reg)
    code = parse_qs(urlsplit(login(client, r.headers["location"]).headers["location"]).query)["code"][0]
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK, "code_verifier": verifier,
            "client_id": reg["client_id"], "client_secret": reg["client_secret"]}
    assert client.post("/token", data=data).status_code == 200
    assert client.post("/token", data=data).status_code == 400


def test_wrong_pkce_verifier_rejected(client):
    reg = register(client)
    r, _ = start_authorize(client, reg)
    code = parse_qs(urlsplit(login(client, r.headers["location"]).headers["location"]).query)["code"][0]
    r = client.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
                                    "code_verifier": "x" * 50, "client_id": reg["client_id"], "client_secret": reg["client_secret"]})
    assert r.status_code == 400 and "code_verifier" in r.text


def test_foreign_resource_rejected(client):
    reg = register(client)
    r, _ = start_authorize(client, reg, resource="https://other.example/mcp")
    assert r.status_code == 302 and "invalid_target" in r.headers["location"]


def test_refresh_rotation_and_reuse_detection(client):
    reg, tokens, _ = full_login(client)
    data = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
            "client_id": reg["client_id"], "client_secret": reg["client_secret"]}
    new = client.post("/token", data=data)
    assert new.status_code == 200
    new = new.json()
    assert new["refresh_token"] != tokens["refresh_token"]
    assert mcp_init(client, new["access_token"]).status_code == 200
    # Der alte (rotierte) Refresh-Token taucht wieder auf -> gestohlen? -> ganze Familie sperren
    assert client.post("/token", data=data).status_code == 400
    assert mcp_init(client, new["access_token"]).status_code == 401
    assert client.post("/token", data={**data, "refresh_token": new["refresh_token"]}).status_code == 400


def test_revocation(client):
    reg, tokens, _ = full_login(client)
    r = client.post("/revoke", data={"token": tokens["access_token"], "client_id": reg["client_id"],
                                     "client_secret": reg["client_secret"]})
    assert r.status_code == 200
    assert mcp_init(client, tokens["access_token"]).status_code == 401


def test_lockout_after_failures(client):
    reg = register(client)
    for _ in range(5):
        r, _ = start_authorize(client, reg)
        assert login(client, r.headers["location"], password="falsch").status_code == 401
    r, _ = start_authorize(client, reg)
    locked = login(client, r.headers["location"])  # selbst richtige Daten werden jetzt abgewiesen
    assert locked.status_code == 401 and "15 Minuten" in locked.text


def test_client_unusable_after_redirect_removed_from_allowlist(tmp_path):
    common = {"BRIDGE_USER": "u@pm.me", "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00", "PUBLIC_URL": BASE,
              "OAUTH_PASSWORD_HASH": PW_HASH, "OAUTH_TOTP_SECRET": SECRET, "DATA_DIR": str(tmp_path)}
    with TestClient(build_app(load_settings(common)), base_url=BASE, follow_redirects=False) as c:
        reg = register(c)
    # Neustart mit geänderter Erlaubnisliste: claude.ai-Callback nicht mehr erlaubt
    narrowed = load_settings({**common, "OAUTH_ALLOWED_REDIRECTS": "https://claude.com/api/mcp/auth_callback"})
    with TestClient(build_app(narrowed), base_url=BASE, follow_redirects=False) as c:
        r, _ = start_authorize(c, reg)
        assert "/login" not in r.headers.get("location", "")
        assert "unauthorized_client" in r.headers.get("location", "") or r.status_code == 400


def test_tokens_stored_only_hashed(client, tmp_path):
    reg, tokens, _ = full_login(client)
    stored = (tmp_path / "oauth.json").read_text(encoding="utf-8")
    assert tokens["refresh_token"] not in stored and tokens["access_token"] not in stored
    assert json.loads(stored)["refresh"]
