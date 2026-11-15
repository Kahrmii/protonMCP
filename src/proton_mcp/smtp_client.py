"""Versand über den SMTP-Dienst der Proton Mail Bridge (STARTTLS + Certificate Pinning)."""

from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

from .config import Settings
from .imap_client import MailError, verify_fingerprint


def send_message(settings: Settings, msg: EmailMessage) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False          # selbstsigniert – stattdessen Pinning (siehe unten)
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with smtplib.SMTP(settings.bridge_host, settings.bridge_smtp_port, timeout=30) as smtp:
            smtp.starttls(context=ctx)
            verify_fingerprint(smtp.sock.getpeercert(binary_form=True), settings.bridge_cert_sha256)
            smtp.login(settings.bridge_user, settings.bridge_password)
            # Absender ist immer das eigene Konto – unabhängig davon, was im Entwurf steht.
            refused = smtp.send_message(msg, from_addr=settings.bridge_user)
    except smtplib.SMTPAuthenticationError as exc:
        raise MailError("SMTP-Anmeldung an der Bridge fehlgeschlagen.") from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise MailError(f"Senden fehlgeschlagen: {type(exc).__name__}.") from exc
    if refused:
        raise MailError(f"Nicht zugestellt an: {', '.join(refused)}.")
