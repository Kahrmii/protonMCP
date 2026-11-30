"""Anhänge: Ordnergrenze, Limits und die Regel 'Anhänge nur im Entwurf, nie senden'."""
import asyncio
import email
import json
import os
from email import policy

import pytest

from proton_mcp import server as server_module
from proton_mcp.attachments import list_files, resolve_file, resolve_files
from proton_mcp.compose import add_attachments, build_message, has_attachments, summarize_outgoing
from proton_mcp.config import load_settings
from proton_mcp.imap_client import MailError, MailStore

ME = "ich@example.org"


@pytest.fixture
def folder(tmp_path):
    base = tmp_path / "freigabe"
    (base / "unter").mkdir(parents=True)
    (base / "Lebenslauf.pdf").write_bytes(b"%PDF-1.4 cv")
    (base / "unter" / "Zeugnis.pdf").write_bytes(b"%PDF-1.4 z")
    (base / ".geheim").write_text("x")
    (base / "~$temp.docx").write_text("x")
    (tmp_path / "ausserhalb.txt").write_text("darf nicht raus")
    return base


# ---------- Ordnergrenze ----------

def test_list_files_shows_only_regular_visible_files(folder):
    names = [f["name"] for f in list_files(str(folder))]
    assert names == ["Lebenslauf.pdf", "unter/Zeugnis.pdf"]
    assert list_files(str(folder))[0]["typ"] == "application/pdf"


@pytest.mark.parametrize("evil", [
    "../ausserhalb.txt", "unter/../../ausserhalb.txt", "..\\ausserhalb.txt",
    "C:\\Windows\\win.ini", "C:/Windows/win.ini", "/etc/passwd", "\\\\server\\share\\x.pdf",
    ".geheim", "~$temp.docx", "gibtsnicht.pdf", "unter", "",
])
def test_resolve_rejects_everything_outside_or_hidden(folder, evil):
    with pytest.raises(MailError):
        resolve_file(str(folder), evil)


def test_resolve_accepts_listed_names(folder):
    assert resolve_file(str(folder), "unter/Zeugnis.pdf").size == len(b"%PDF-1.4 z")
    assert resolve_file(str(folder), "unter\\Zeugnis.pdf").name == "unter/Zeugnis.pdf"


def test_symlink_out_of_folder_is_rejected(folder, tmp_path):
    link = folder / "link.txt"
    try:
        os.symlink(tmp_path / "ausserhalb.txt", link)
    except (OSError, NotImplementedError):
        pytest.skip("Symlinks auf diesem System nicht erlaubt")
    assert "link.txt" not in [f["name"] for f in list_files(str(folder))]
    with pytest.raises(MailError):
        resolve_file(str(folder), "link.txt")


def test_limits_and_not_configured(folder):
    with pytest.raises(MailError, match="Höchstens 1"):
        resolve_files(str(folder), ["Lebenslauf.pdf", "unter/Zeugnis.pdf"], 1, 10**6, 10**6)
    with pytest.raises(MailError, match="zu groß"):
        resolve_files(str(folder), ["Lebenslauf.pdf"], 5, 3, 10**6)
    with pytest.raises(MailError, match="zusammen zu groß"):
        resolve_files(str(folder), ["Lebenslauf.pdf", "unter/Zeugnis.pdf"], 5, 10**6, 15)
    with pytest.raises(MailError, match="nicht eingerichtet"):
        list_files("")


def test_add_attachments_to_message(folder):
    msg = build_message(ME, ["max@example.com"], "Bewerbung", "Hallo")
    add_attachments(msg, resolve_files(str(folder), ["unter/Zeugnis.pdf"], 5, 10**6, 10**6))
    assert has_attachments(msg)
    s = summarize_outgoing(msg)
    assert s["anhaenge"] == ["Zeugnis.pdf"] and s["text"] == "Hallo"
    assert not has_attachments(build_message(ME, ["max@example.com"], "x", "y"))


# ---------- Ablauf: Entwurf mit Anhang ja, Senden nur an die Vertrauensliste ----------

TRUSTED = "papa@example.de"


@pytest.fixture
def env(folder, tmp_path, monkeypatch, allowlist=TRUSTED):
    return _make_env(folder, tmp_path, monkeypatch, allowlist)


def _make_env(folder, tmp_path, monkeypatch, allowlist):
    drafts: dict[str, bytes] = {}
    sent: list = []

    def append_draft(self, msg):
        draft_id = f"Drafts:{len(drafts) + 1}"
        drafts[draft_id] = msg.as_bytes()
        return draft_id

    monkeypatch.setattr(MailStore, "append_draft", append_draft)
    monkeypatch.setattr(MailStore, "fetch_draft", lambda self, d: email.message_from_bytes(drafts[d], policy=policy.default))
    monkeypatch.setattr(MailStore, "is_known_address", lambda self, a: True)
    monkeypatch.setattr(MailStore, "move", lambda self, *a, **k: ("Trash", 1))
    monkeypatch.setattr(server_module, "send_message", lambda settings, msg: sent.append(msg))
    settings = load_settings({"BRIDGE_USER": ME, "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00",
                              "SEND_ENABLED": "true", "DATA_DIR": str(tmp_path), "ATTACHMENT_DIR": str(folder),
                              "ATTACHMENT_SEND_ALLOWLIST": allowlist})
    mcp = server_module.build_server(settings)

    def call(name, **args):
        try:
            return json.loads(asyncio.run(mcp.call_tool(name, args)).content[0].text)
        except Exception as exc:
            return {"FEHLER": str(exc)}
    return call, sent, drafts, mcp


def test_attachment_to_untrusted_recipient_is_drafted_but_never_sent(env):
    call, sent, drafts, _ = env
    assert [f["name"] for f in call("dateien_auflisten")["dateien"]] == ["Lebenslauf.pdf", "unter/Zeugnis.pdf"]
    d = call("entwurf_erstellen", an=["max@example.com"], betreff="Bewerbung", text="Hallo", anhaenge=["Lebenslauf.pdf"])
    assert d["anhaenge"] == ["Lebenslauf.pdf"] and "selbst in Proton Mail" in d["hinweis"]
    stored = email.message_from_bytes(drafts[d["entwurf_id"]], policy=policy.default)
    assert [p.get_content() for p in stored.iter_attachments()] == [b"%PDF-1.4 cv"]
    blocked = call("entwurf_senden", entwurf_id=d["entwurf_id"])
    assert "Vertrauensliste" in blocked["FEHLER"] and "max@example.com" in blocked["FEHLER"] and sent == []


def test_attachment_to_trusted_recipient_is_sent_with_attachment(env):
    call, sent, _, _ = env
    d = call("entwurf_erstellen", an=["Papa@Example.de"], betreff="Bewerbung", text="Hallo Papa",
             anhaenge=["Lebenslauf.pdf", "unter/Zeugnis.pdf"])
    assert "entwurf_senden" in d["hinweis"]
    r = call("entwurf_senden", entwurf_id=d["entwurf_id"])
    assert r["gesendet"] is True and r["anhaenge"] == ["Lebenslauf.pdf", "Zeugnis.pdf"]
    assert [p.get_content() for p in sent[0].iter_attachments()] == [b"%PDF-1.4 cv", b"%PDF-1.4 z"]


def test_every_recipient_must_be_trusted(env):
    call, sent, _, _ = env
    d = call("entwurf_erstellen", an=[TRUSTED], cc=["fremd@example.com"], betreff="x", text="y", anhaenge=["Lebenslauf.pdf"])
    r = call("entwurf_senden", entwurf_id=d["entwurf_id"])
    assert "fremd@example.com" in r["FEHLER"] and sent == []


def test_empty_allowlist_never_sends_attachments(folder, tmp_path, monkeypatch):
    call, sent, _, _ = _make_env(folder, tmp_path, monkeypatch, allowlist="")
    d = call("entwurf_erstellen", an=[TRUSTED], betreff="x", text="y", anhaenge=["Lebenslauf.pdf"])
    assert "Vertrauensliste" in call("entwurf_senden", entwurf_id=d["entwurf_id"])["FEHLER"] and sent == []


def test_draft_outside_folder_rejected_and_nothing_stored(env):
    call, _, drafts, _ = env
    r = call("entwurf_erstellen", an=["max@example.com"], betreff="x", text="y", anhaenge=["../ausserhalb.txt"])
    assert "Ungültiger Dateiname" in r["FEHLER"] and drafts == {}


def test_draft_without_attachment_can_still_be_sent(env):
    call, sent, _, _ = env
    d = call("entwurf_erstellen", an=["max@example.com"], betreff="x", text="y")
    assert call("entwurf_senden", entwurf_id=d["entwurf_id"])["gesendet"] is True and len(sent) == 1


def test_send_tools_have_no_attachment_parameter(env):
    *_, mcp = env
    tools = {t.name: t for t in asyncio.run(mcp.list_tools())}
    assert "anhaenge" in tools["entwurf_erstellen"].input_schema["properties"]
    assert "anhaenge" in tools["antworten"].input_schema["properties"]
    assert "anhaenge" not in tools["mail_senden"].input_schema["properties"]


def test_listing_tool_only_when_configured():
    base = {"BRIDGE_USER": ME, "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00"}
    names = {t.name for t in asyncio.run(server_module.build_server(load_settings(base)).list_tools())}
    assert "dateien_auflisten" not in names
