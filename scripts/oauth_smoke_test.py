"""Spielt den OAuth-Flow so durch, wie claude.ai es tut – nur mit lokaler Callback-URL.

1. Client registrieren (Dynamic Client Registration)
2. Autorisierungs-URL ausgeben -> im Browser öffnen und anmelden
3. Callback auf 127.0.0.1:8799 abfangen, Code + PKCE gegen Tokens tauschen
4. /mcp mit dem Token aufrufen (initialize, tools/list, ordner_auflisten)

Der Server muss dafür die lokale Callback-URL erlauben, z. B. so starten:
  OAUTH_ALLOWED_REDIRECTS=http://127.0.0.1:8799/callback  (zusätzlich zu den claude.ai-URLs)
Tokens werden nie ausgegeben.

Aufruf:  python scripts/oauth_smoke_test.py [basis-url]
"""

import base64
import hashlib
import http.server
import json
import secrets
import sys
import threading
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlencode, urlsplit


class Response:
    def __init__(self, status, headers, body):
        self.status_code, self.headers, self.text = status, headers, body

    def json(self):
        return json.loads(self.text)


def _request(method, url, json_body=None, data=None, headers=None):
    """Kleiner HTTP-Helfer nur mit der Standardbibliothek (keine Zusatzpakete nötig)."""
    headers = dict(headers or {})
    body = None
    if json_body is not None:
        body, headers["Content-Type"] = json.dumps(json_body).encode(), "application/json"
    elif data is not None:
        body, headers["Content-Type"] = urlencode(data).encode(), "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read().decode())
    except urllib.error.HTTPError as e:
        return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode())


class httpx:  # noqa: N801 – minimale Nachbildung der benötigten httpx-Aufrufe
    @staticmethod
    def get(url):
        return _request("GET", url)

    @staticmethod
    def post(url, json=None, data=None, headers=None):
        return _request("POST", url, json_body=json, data=data, headers=headers)

    class Client:
        def __init__(self, base_url, headers, timeout=60):
            self.base_url, self.headers = base_url, headers

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, path, json=None, headers=None):
            return _request("POST", self.base_url + path, json_body=json, headers={**self.headers, **(headers or {})})


BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8765"
CALLBACK = "http://127.0.0.1:8799/callback"
result: dict = {}


class CallbackHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        result.update({k: v[0] for k, v in q.items()})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write("<h1>Fertig – du kannst dieses Fenster schließen.</h1>".encode())
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    def log_message(self, *args):
        pass


def step(text):
    print(f"[OK] {text}", flush=True)


def main():
    meta = httpx.get(f"{BASE}/.well-known/oauth-protected-resource/mcp").json()
    as_meta = httpx.get(f"{BASE}/.well-known/oauth-authorization-server").json()
    step(f"Metadaten: Ressource {meta['resource']}, Autorisierungsserver {as_meta['issuer']}")
    unauth = httpx.post(f"{BASE}/mcp", json={})
    assert unauth.status_code == 401, unauth.status_code
    step("/mcp ohne Token -> 401")

    reg = httpx.post(as_meta["registration_endpoint"], json={
        "redirect_uris": [CALLBACK], "client_name": "Lokaler Test-Client",
        "grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_method": "client_secret_post"})
    assert reg.status_code == 201, reg.text
    reg = reg.json()
    step(f"Client registriert ({reg['client_id'][:8]}…)")

    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(16)
    url = as_meta["authorization_endpoint"] + "?" + urlencode({
        "response_type": "code", "client_id": reg["client_id"], "redirect_uri": CALLBACK, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "resource": meta["resource"], "scope": "mail"})
    print(f"\nIm Browser öffnen und anmelden:\n{url}\n", flush=True)

    server = http.server.HTTPServer(("127.0.0.1", 8799), CallbackHandler)
    server.timeout = 600
    server.serve_forever()
    assert "code" in result, f"Kein Code erhalten: {result}"
    assert result.get("state") == state, "state passt nicht (CSRF-Schutz)!"
    step("Callback mit Code erhalten, state stimmt")

    tok = httpx.post(as_meta["token_endpoint"], data={
        "grant_type": "authorization_code", "code": result["code"], "redirect_uri": CALLBACK, "code_verifier": verifier,
        "client_id": reg["client_id"], "client_secret": reg["client_secret"], "resource": meta["resource"]})
    assert tok.status_code == 200, tok.text
    tok = tok.json()
    step(f"Tokens erhalten (Access {tok['expires_in']} s gültig, Refresh vorhanden: {bool(tok.get('refresh_token'))})")

    headers = {"Authorization": f"Bearer {tok['access_token']}", "Accept": "application/json, text/event-stream"}
    with httpx.Client(base_url=BASE, headers=headers, timeout=60) as c:
        def rpc(payload, extra=None):
            r = c.post("/mcp", json=payload, headers=extra or {})
            for line in r.text.splitlines():
                line = line.removeprefix("data:").strip()
                if line.startswith("{"):
                    return r, json.loads(line)
            return r, None
        r, init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}})
        extra = {"mcp-protocol-version": init["result"]["protocolVersion"]}
        if r.headers.get("mcp-session-id"):
            extra["mcp-session-id"] = r.headers["mcp-session-id"]
        c.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=extra)
        _, tools = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, extra)
        step(f"tools/list: {len(tools['result']['tools'])} Tools")
        _, call = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "ordner_auflisten", "arguments": {}}}, extra)
        folders = json.loads(call["result"]["content"][0]["text"])["ordner"]
        step(f"ordner_auflisten über OAuth: {len(folders)} Ordner")

    ref = httpx.post(as_meta["token_endpoint"], data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                                                       "client_id": reg["client_id"], "client_secret": reg["client_secret"]})
    assert ref.status_code == 200, ref.text
    step("Refresh-Token getauscht (Rotation)")
    httpx.post(as_meta["revocation_endpoint"], data={"token": ref.json()["access_token"], "client_id": reg["client_id"],
                                                      "client_secret": reg["client_secret"]})
    step("Test-Tokens widerrufen")
    print("\nALLES OK")


if __name__ == "__main__":
    main()
