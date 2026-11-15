"""Antwort-Entwurf -> Senden, mit gefälschtem Postfach und SMTP (kein Netzwerk)."""
import asyncio
import email
import json
from email import policy

import pytest

from proton_mcp import server as server_module
from proton_mcp.config import load_settings
from proton_mcp.imap_client import MailStore
from proton_mcp.state import ReplyThreading

ME = "ich@example.org"
ORIGINAL = email.message_from_string(
    "From: Max <max@example.com>\nTo: ich@example.org\nSubject: Termin\n"
    "Message-ID: <orig-1@example.com>\nReferences: <root-0@example.com>\n\nPasst 15 Uhr?\n",
    policy=policy.default)


def test_reply_threading_store(tmp_path):
    st = ReplyThreading(tmp_path / "x.json")
    st.remember("Drafts:1", "a@x", ["r@x", "a@x"])
    assert ReplyThreading(tmp_path / "x.json").get("Drafts:1") == ("a@x", ["r@x", "a@x"])  # überlebt Neustart
    st.forget("Drafts:1")
    assert st.get("Drafts:1") == (None, [])


@pytest.fixture
def env(tmp_path, monkeypatch):
    drafts: dict[str, bytes] = {}
    sent: list = []
    moved: list = []

    def append_draft(self, msg):
        # Wie die Bridge: Thread-Header gehen beim Speichern verloren.
        stored = email.message_from_bytes(msg.as_bytes(), policy=policy.default)
        del stored["In-Reply-To"]
        stored.replace_header("References", "<proton-internal-id>") if stored["References"] else None
        draft_id = f"Drafts:{len(drafts) + 1}"
        drafts[draft_id] = stored.as_bytes()
        return draft_id

    monkeypatch.setattr(MailStore, "fetch_message", lambda self, f, u: (ORIGINAL, (b"\\Seen",), None))
    monkeypatch.setattr(MailStore, "append_draft", append_draft)
    monkeypatch.setattr(MailStore, "fetch_draft",
                        lambda self, d: email.message_from_bytes(drafts[d], policy=policy.default))
    monkeypatch.setattr(MailStore, "is_known_address", lambda self, a: a == "max@example.com")
    monkeypatch.setattr(MailStore, "move", lambda self, ids, target=None, special=None: moved.append(ids) or ("Trash", 1))
    monkeypatch.setattr(server_module, "send_message", lambda settings, msg: sent.append(msg))
    settings = load_settings({"BRIDGE_USER": ME, "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00",
                              "SEND_ENABLED": "true", "DATA_DIR": str(tmp_path), "SEND_LIMIT_PER_HOUR": "2"})
    mcp = server_module.build_server(settings)

    def call(name, **args):
        try:
            return json.loads(asyncio.run(mcp.call_tool(name, args)).content[0].text)
        except Exception as exc:
            return {"FEHLER": str(exc)}
    return call, sent, moved


def test_reply_draft_then_send_keeps_threading(env):
    call, sent, moved = env
    draft = call("antworten", mail_id="INBOX:5", text="Ja, passt!")
    assert draft["an"] == ["max@example.com"] and draft["betreff"] == "Re: Termin"
    result = call("entwurf_senden", entwurf_id=draft["entwurf_id"])
    assert result["gesendet"] is True
    msg = sent[0]
    assert msg["In-Reply-To"] == "<orig-1@example.com>"
    assert msg["References"] == "<root-0@example.com> <orig-1@example.com>"  # nicht die Proton-interne ID
    assert msg["From"] == ME
    assert moved == [[draft["entwurf_id"]]]  # Entwurf danach in den Papierkorb


def test_unknown_recipient_and_send_limit(env):
    call, sent, _ = env
    blocked = call("mail_senden", an=["evil@attacker.example"], betreff="x", text="y")
    assert "noch keinen Mailverkehr" in blocked["FEHLER"] and not sent
    assert call("mail_senden", an=["max@example.com"], betreff="1", text="a")["gesendet"]
    assert call("mail_senden", an=["max@example.com"], betreff="2", text="b")["gesendet"]
    assert "Sendelimit" in call("mail_senden", an=["max@example.com"], betreff="3", text="c")["FEHLER"]
    assert len(sent) == 2
