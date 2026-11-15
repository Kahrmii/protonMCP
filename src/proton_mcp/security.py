"""Passwort-Hashing (scrypt) und TOTP (RFC 6238) – nur Standardbibliothek."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time

# ---------- Passwort: scrypt ----------
# scrypt ist "memory-hard": Raten mit GPUs/ASICs wird teuer. Parameter nach OWASP-Empfehlung.
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
                            maxmem=_SCRYPT_MAXMEM, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt_hex, digest_hex = stored.split("$")
        if algo != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p),
                                maxmem=_SCRYPT_MAXMEM, dklen=len(digest_hex) // 2)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)  # konstante Laufzeit gegen Timing-Angriffe


# ---------- TOTP (RFC 6238, kompatibel mit Google Authenticator, Aegis, Proton Pass …) ----------

TOTP_DIGITS = 6
TOTP_PERIOD = 30


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")  # 160 Bit


def _b32decode(secret: str) -> bytes:
    secret = secret.strip().replace(" ", "").upper()
    return base64.b32decode(secret + "=" * (-len(secret) % 8))


def totp_at(secret: str, counter: int, digits: int = TOTP_DIGITS, digest=hashlib.sha1) -> str:
    mac = hmac.new(_b32decode(secret), struct.pack(">Q", counter), digest).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


class TotpVerifier:
    """Prüft Codes mit ±1 Zeitfenster Toleranz und verhindert, dass ein Code zweimal benutzt wird."""

    def __init__(self, secret: str, clock=time.time):
        self.secret = secret
        self.clock = clock
        self._last_used_counter = -1

    def verify(self, code: str) -> bool:
        code = code.strip().replace(" ", "")
        if not (code.isdigit() and len(code) == TOTP_DIGITS):
            return False
        now = int(self.clock() // TOTP_PERIOD)
        for counter in (now - 1, now, now + 1):
            if hmac.compare_digest(totp_at(self.secret, counter), code):
                if counter <= self._last_used_counter:
                    return False  # Replay: dieser (oder ein älterer) Code wurde schon benutzt
                self._last_used_counter = counter
                return True
        return False


def provisioning_uri(secret: str, account: str, issuer: str = "Proton-Mail-MCP") -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}")


def token_hash(token: str) -> str:
    """Tokens werden nur gehasht gespeichert – ein geleakter Speicher verrät keine gültigen Tokens."""
    return hashlib.sha256(token.encode()).hexdigest()
