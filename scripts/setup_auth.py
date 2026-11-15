"""Richtet den Login für den OAuth-Server ein: Passwort + TOTP (Authenticator-App).

Aufruf im Projektordner:   python scripts/setup_auth.py

Schreibt OAUTH_PASSWORD_HASH und OAUTH_TOTP_SECRET in die .env.
Das Passwort selbst wird nirgends gespeichert – nur ein scrypt-Hash.
"""

import getpass
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from proton_mcp.security import TotpVerifier, hash_password, new_totp_secret, provisioning_uri  # noqa: E402

ENV = Path(".env")
MIN_LENGTH = 14


def set_env_value(text: str, key: str, value: str) -> str:
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    line = f"{key}={value}"
    return pattern.sub(lambda _m: line, text) if pattern.search(text) else text.rstrip("\n") + f"\n{line}\n"


def main() -> None:
    if not ENV.exists():
        sys.exit("Keine .env gefunden. Bitte im Projektordner ausführen (und vorher .env.example nach .env kopieren).")

    print("== Passwort für die Anmeldeseite ==")
    print(f"Mindestens {MIN_LENGTH} Zeichen. Nicht dein Proton-Passwort wiederverwenden!")
    while True:
        pw = getpass.getpass("Neues Passwort: ")
        if len(pw) < MIN_LENGTH:
            print(f"Zu kurz (mindestens {MIN_LENGTH} Zeichen).")
            continue
        if getpass.getpass("Wiederholen:    ") != pw:
            print("Stimmt nicht überein.")
            continue
        break
    print("Berechne Hash (scrypt, dauert kurz) ...")
    pw_hash = hash_password(pw)

    secret = new_totp_secret()
    account = input("\nName für den Eintrag in der Authenticator-App [proton-mail-mcp]: ").strip() or "proton-mail-mcp"
    print("\n== TOTP einrichten ==")
    print("In der Authenticator-App (z. B. Aegis, Ente Auth, 2FAS) 'Schlüssel manuell eingeben' wählen:")
    print(f"  Schlüssel: {' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}")
    print("  Typ: zeitbasiert (TOTP), 6 Stellen, 30 Sekunden, SHA1")
    print(f"Oder diese URI importieren:\n  {provisioning_uri(secret, account)}")
    print("\nHinweis: Am sichersten ist eine eigene Authenticator-App statt des Passwortmanagers, in dem auch das")
    print("Passwort liegt – sonst sind beide Faktoren an einem Ort.")

    verifier = TotpVerifier(secret)
    for _ in range(3):
        code = input("\nZur Kontrolle den aktuellen 6-stelligen Code eingeben: ")
        if verifier.verify(code):
            break
        print("Code passt nicht. Uhrzeit von PC und Handy prüfen und erneut versuchen.")
    else:
        sys.exit("Abgebrochen – nichts wurde geändert.")

    text = ENV.read_text(encoding="utf-8")
    written = []
    for key, value in (("OAUTH_PASSWORD_HASH", pw_hash), ("OAUTH_TOTP_SECRET", secret)):
        # Ist der Wert als Datei ausgelagert (Docker Secret), dorthin schreiben – sonst in die .env.
        file_ref = re.search(rf"^{key}_FILE=(.+)$", text, re.MULTILINE)
        if file_ref:
            target = Path(file_ref.group(1).strip())
            target.write_text(value + "\n", encoding="utf-8")
            written.append(str(target.resolve()))
        else:
            text = set_env_value(text, key, value)
            written.append(f"{ENV.resolve()} ({key})")
    ENV.write_text(text, encoding="utf-8")
    print("\nFertig: gespeichert in\n  " + "\n  ".join(written))
    print("Bestehende Logins bleiben gültig, bis ihre Tokens ablaufen; zum sofortigen Abmelden data/oauth.json löschen.")


if __name__ == "__main__":
    main()
