"""Verschiebt Geheimwerte aus der .env in einzelne Dateien unter secrets/ (für Docker Secrets).

Danach steht in der .env nur noch z. B.  BRIDGE_PASSWORD_FILE=secrets/bridge_password.txt
Gibt nur Namen aus, nie Werte. Mehrfach ausführbar (bereits verschobene Werte werden übersprungen).

Aufruf im Projektordner:  python scripts/env_to_secrets.py
"""

import re
from pathlib import Path

ENV = Path(".env")
SECRETS_DIR = Path("secrets")
SECRET_KEYS = {
    "BRIDGE_PASSWORD": "bridge_password.txt",
    "OAUTH_PASSWORD_HASH": "oauth_password_hash.txt",
    "OAUTH_TOTP_SECRET": "oauth_totp_secret.txt",
}


def main() -> None:
    text = ENV.read_text(encoding="utf-8")
    SECRETS_DIR.mkdir(exist_ok=True)
    for key, filename in SECRET_KEYS.items():
        target = SECRETS_DIR / filename
        match = re.search(rf"^{key}=(.*)$", text, re.MULTILINE)
        value = match.group(1).strip() if match else ""
        file_line = f"{key}_FILE=secrets/{filename}"
        if value:
            target.write_text(value + "\n", encoding="utf-8")
            text = text.replace(match.group(0), file_line)
            print(f"verschoben: {key} -> {target}")
        elif target.exists():
            if f"{key}_FILE=" not in text:
                text = text.rstrip("\n") + f"\n{file_line}\n"
            print(f"bereits ausgelagert: {key}")
        else:
            print(f"FEHLT: {key} (weder in .env noch in {target})")
    ENV.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
