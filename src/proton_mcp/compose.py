"""Neue Mails und Antworten zusammenbauen (ohne Netzwerk, gut testbar)."""

from __future__ import annotations

import re
from email.message import EmailMessage
from email.utils import formatdate, getaddresses, make_msgid, parseaddr

from .imap_client import MailError, message_ids
from .textclean import extract_body, strip_quotes, truncate

MAX_TEXT_CHARS = 20_000
QUOTE_CHARS = 2_000
# Beginn des zitierten Verlaufs, den build_reply anhängt ("Am … schrieb …:" gefolgt von "> …")
_QUOTE_HEADER = re.compile(r"\n\nAm [^\n]* schrieb [^\n]*:\n>")
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def normalize_addresses(values: list[str] | None) -> list[str]:
    """Prüft und vereinheitlicht Adressen ('Max <max@x.de>' oder 'max@x.de' -> 'max@x.de')."""
    result: list[str] = []
    for value in values or []:
        _name, addr = parseaddr(value)
        addr = addr.strip().lower()
        if not _EMAIL.match(addr):
            raise MailError(f"Ungültige E-Mail-Adresse: '{value}'.")
        if addr not in result:
            result.append(addr)
    return result


def header_addresses(value) -> list[str]:
    """Adressen aus einem Header wie To/Cc – korrekt auch bei Namen mit Komma ('"Muster, Max" <m@x.de>')."""
    return normalize_addresses([addr for _name, addr in getaddresses([str(value or "")]) if addr])


def check_recipient_count(to: list[str], cc: list[str], maximum: int) -> None:
    if not to:
        raise MailError("Mindestens ein Empfänger ('an') ist nötig.")
    if len(to) + len(cc) > maximum:
        raise MailError(f"Höchstens {maximum} Empfänger pro Mail erlaubt.")


def build_message(sender: str, to: list[str], subject: str, text: str, cc: list[str] | None = None,
                  in_reply_to: str | None = None, references: list[str] | None = None) -> EmailMessage:
    if not subject.strip():
        raise MailError("Betreff fehlt.")
    if not text.strip():
        raise MailError("Text fehlt.")
    if len(text) > MAX_TEXT_CHARS:
        raise MailError(f"Text zu lang (höchstens {MAX_TEXT_CHARS} Zeichen).")
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = " ".join(subject.split())  # keine Zeilenumbrüche im Header (Header-Injection)
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2] or None)
    if in_reply_to:
        msg["In-Reply-To"] = f"<{in_reply_to}>"
    if references:
        msg["References"] = " ".join(f"<{r}>" for r in references)
    msg.set_content(text.strip() + "\n")
    return msg


def add_attachments(msg: EmailMessage, files) -> None:
    """Hängt Dateien an (nur für Entwürfe – Sende-Tools lehnen Mails mit Anhängen ab)."""
    for f in files:
        maintype, _, subtype = f.mime_type.partition("/")
        msg.add_attachment(f.path.read_bytes(), maintype=maintype, subtype=subtype or "octet-stream",
                           filename=f.name.rsplit("/", 1)[-1])


def copy_attachments(source: EmailMessage, target: EmailMessage) -> list[str]:
    """Übernimmt die Anhänge eines Entwurfs in die neu aufgebaute Versand-Mail."""
    names = []
    for part in source.iter_attachments() if source.is_multipart() else []:
        payload = part.get_payload(decode=True) or b""
        name = part.get_filename() or "anhang"
        target.add_attachment(payload, maintype=part.get_content_maintype(), subtype=part.get_content_subtype(),
                              filename=name)
        names.append(name)
    return names


def has_attachments(msg: EmailMessage) -> bool:
    return any(True for _ in msg.iter_attachments()) if msg.is_multipart() else False


def reply_subject(subject: str) -> str:
    subject = " ".join(str(subject or "").split())
    return subject if re.match(r"^(re|aw|antw)\s*:", subject, re.IGNORECASE) else f"Re: {subject}"


def reply_recipients(original: EmailMessage, own_address: str, reply_all: bool) -> tuple[list[str], list[str]]:
    own = own_address.lower()
    primary = original.get("Reply-To") or original.get("From") or ""
    to = [a.lower() for _n, a in getaddresses([str(primary)]) if a]
    cc: list[str] = []
    if reply_all:
        others = getaddresses([str(original.get("To") or ""), str(original.get("Cc") or "")])
        cc = [a.lower() for _n, a in others if a]
    # Nicht an mich selbst; keine Duplikate.
    to = [a for a in dict.fromkeys(to) if a != own]
    cc = [a for a in dict.fromkeys(cc) if a != own and a not in to]
    if not to and cc:
        to, cc = cc[:1], cc[1:]
    if not to:
        raise MailError("Kein Empfänger für die Antwort gefunden (Mail stammt von dir selbst?).")
    return to, cc


def build_reply(original: EmailMessage, sender: str, text: str, reply_all: bool, original_date: str) -> EmailMessage:
    to, cc = reply_recipients(original, sender, reply_all)
    orig_ids = message_ids(original.get("Message-ID"))
    refs = message_ids(original.get("References")) + orig_ids
    quoted, _ = truncate(strip_quotes(extract_body(original)), QUOTE_CHARS)
    author = str(original.get("From") or "unbekannt")
    quote_block = "\n".join("> " + line if line else ">" for line in quoted.split("\n"))
    body = f"{text.strip()}\n\nAm {original_date} schrieb {author}:\n{quote_block}"
    return build_message(sender, to, reply_subject(str(original.get("Subject") or "")), body, cc,
                         in_reply_to=orig_ids[0] if orig_ids else None, references=list(dict.fromkeys(refs)))


def summarize_outgoing(msg: EmailMessage) -> dict:
    """Kompakte Zusammenfassung zum Vorlesen/Bestätigen (ohne zitierten Verlauf)."""
    body = msg.get_body(preferencelist=("plain",)) if msg.is_multipart() else msg
    text = body.get_content() if body is not None else ""
    own_text = _QUOTE_HEADER.split(text, maxsplit=1)[0].strip()
    return {
        "an": [a for _n, a in getaddresses([str(msg.get("To") or "")]) if a],
        "cc": [a for _n, a in getaddresses([str(msg.get("Cc") or "")]) if a],
        "betreff": str(msg["Subject"]),
        "text": own_text,
        "anhaenge": [p.get_filename() for p in msg.iter_attachments()] if msg.is_multipart() else [],
    }


def domains(addresses: list[str]) -> list[str]:
    """Für das Audit-Log: nur Domains, keine vollständigen Adressen."""
    return sorted({a.rpartition("@")[2] for a in addresses})
