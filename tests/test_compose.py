import asyncio
import email
from email import policy

import pytest

from proton_mcp.compose import (build_message, build_reply, check_recipient_count, domains, header_addresses,
                                normalize_addresses, reply_recipients, reply_subject, summarize_outgoing)
from proton_mcp.config import load_settings
from proton_mcp.imap_client import MailError
from proton_mcp.server import build_server

ME = "ich@example.org"


def _mail(raw: str):
    return email.message_from_string(raw, policy=policy.default)


ORIGINAL = _mail(
    "From: Max Muster <max@example.com>\n"
    "To: ich@example.org, anna@example.com\n"
    "Cc: \"Muster, Erika\" <erika@example.com>\n"
    "Subject: Termin morgen\n"
    "Message-ID: <orig-1@example.com>\n"
    "References: <root-0@example.com>\n\n"
    "Hallo Aaron,\npasst dir 15 Uhr?\n\n-- \nMax\n"
)


def test_normalize_and_validate_addresses():
    assert normalize_addresses(["Max <MAX@Example.com>", "max@example.com"]) == ["max@example.com"]
    for bad in ["kein-at", "a@b", "a b@c.de", "x@y.de\nBcc: evil@z.de"]:
        with pytest.raises(MailError):
            normalize_addresses([bad])


def test_header_addresses_handles_commas_in_names():
    assert header_addresses('"Muster, Erika" <erika@example.com>, max@example.com') == ["erika@example.com", "max@example.com"]


def test_recipient_limits():
    check_recipient_count(["a@b.de"], [], 5)
    with pytest.raises(MailError):
        check_recipient_count([], ["a@b.de"], 5)
    with pytest.raises(MailError, match="Höchstens 2"):
        check_recipient_count(["a@b.de", "c@d.de"], ["e@f.de"], 2)


def test_build_message_blocks_header_injection_and_sets_ids():
    msg = build_message(ME, ["max@example.com"], "Hallo\r\nBcc: evil@example.com", "Text")
    assert msg["Subject"] == "Hallo Bcc: evil@example.com"
    assert msg["Bcc"] is None
    assert msg["Message-ID"].endswith("@example.org>")
    with pytest.raises(MailError):
        build_message(ME, ["max@example.com"], "Betreff", "   ")


def test_reply_subject():
    assert reply_subject("Termin") == "Re: Termin"
    assert reply_subject("AW: Termin") == "AW: Termin"
    assert reply_subject("re:Termin") == "re:Termin"


def test_reply_recipients():
    assert reply_recipients(ORIGINAL, ME, False) == (["max@example.com"], [])
    to, cc = reply_recipients(ORIGINAL, ME, True)
    assert to == ["max@example.com"] and cc == ["anna@example.com", "erika@example.com"]  # ich selbst nicht


def test_build_reply_threading_and_quote():
    reply = build_reply(ORIGINAL, ME, "Ja, passt!", False, "2026-11-15 10:00")
    assert reply["Subject"] == "Re: Termin morgen"
    assert reply["In-Reply-To"] == "<orig-1@example.com>"
    assert reply["References"] == "<root-0@example.com> <orig-1@example.com>"
    body = reply.get_content()
    assert body.startswith("Ja, passt!\n\nAm 2026-11-15 10:00 schrieb Max Muster <max@example.com>:\n> Hallo Aaron,")
    assert "-- " not in body  # Signatur des Originals wird nicht mitzitiert
    summary = summarize_outgoing(reply)
    assert summary["text"] == "Ja, passt!" and summary["an"] == ["max@example.com"]


def test_summary_keeps_own_paragraph_starting_with_am():
    msg = build_message(ME, ["max@example.com"], "Info", "Hallo,\n\nAm Montag bin ich da.")
    assert summarize_outgoing(msg)["text"] == "Hallo,\n\nAm Montag bin ich da."


def test_domains_for_log():
    assert domains(["a@x.de", "b@x.de", "c@y.com"]) == ["x.de", "y.com"]


def _tools(send_enabled: bool) -> set[str]:
    env = {"BRIDGE_USER": ME, "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00",
           "SEND_ENABLED": "true" if send_enabled else "false"}
    return {t.name: t for t in asyncio.run(build_server(load_settings(env)).list_tools())}


def test_send_tools_only_registered_when_enabled():
    off, on = _tools(False), _tools(True)
    assert {"entwurf_erstellen", "antworten"} <= set(off)
    assert "mail_senden" not in off and "entwurf_senden" not in off
    assert {"mail_senden", "entwurf_senden"} <= set(on)
    assert on["mail_senden"].annotations.destructive_hint is True
    assert on["mail_senden"].annotations.open_world_hint is True
