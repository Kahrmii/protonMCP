import asyncio
import email
from datetime import date
from email import policy

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from proton_mcp.audit import RateLimiter, audited
from proton_mcp.config import ConfigError, load_settings
from proton_mcp.imap_client import (MailError, build_search_criteria, message_ids, parse_id,
                                    summarize_headers, verify_fingerprint)
from proton_mcp.textclean import extract_body, html_to_text, list_attachments, strip_quotes, truncate


# ---------- Textbereinigung ----------

def test_html_to_text_drops_scripts_and_styles():
    html = "<html><head><style>p{}</style></head><body><p>Hallo&nbsp;Welt</p><script>evil()</script><ul><li>A</li><li>B</li></ul></body></html>"
    text = html_to_text(html)
    assert "evil" not in text and "p{}" not in text
    assert "Hallo Welt" in text
    assert "• A" in text and "• B" in text


def test_strip_quotes_cuts_reply_history():
    text = "Danke, passt!\n\nAm 12.11.2026 um 10:00 schrieb Max <max@example.com>:\n> Alte Mail\n> mehr"
    assert strip_quotes(text) == "Danke, passt!"


def test_strip_quotes_english_and_quote_lines():
    text = "Sure.\n> inline quote\nBye\nOn Tue, Nov 10, 2026 Bob wrote:\nold"
    assert strip_quotes(text) == "Sure.\nBye"


def test_truncate():
    assert truncate("kurz", 10) == ("kurz", False)
    out, cut = truncate("wort " * 100, 50)
    assert cut and out.endswith("[gekürzt]") and len(out) < 70


def _mail(raw: str):
    return email.message_from_string(raw, policy=policy.default)


def test_extract_body_prefers_plain_and_lists_attachments():
    raw = (
        "From: a@example.com\nSubject: Test\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: multipart/alternative; boundary=\"Y\"\n\n"
        "--Y\nContent-Type: text/plain; charset=utf-8\n\nPlain Text\n"
        "--Y\nContent-Type: text/html; charset=utf-8\n\n<p>HTML</p>\n--Y--\n"
        "--X\nContent-Type: application/pdf\nContent-Disposition: attachment; filename=\"rechnung.pdf\"\n"
        "Content-Transfer-Encoding: base64\n\nJVBERi0xLjQK\n--X--\n"
    )
    msg = _mail(raw)
    assert extract_body(msg) == "Plain Text"
    atts = list_attachments(msg)
    assert atts == [{"name": "rechnung.pdf", "typ": "application/pdf", "groesse_kb": 1}]


def test_extract_body_html_only():
    msg = _mail("Content-Type: text/html; charset=utf-8\n\n<div>Nur <b>HTML</b></div>")
    assert extract_body(msg) == "Nur HTML"


# ---------- IMAP-Hilfen ----------

def test_parse_id_roundtrip_and_errors():
    assert parse_id("INBOX:42") == ("INBOX", 42)
    assert parse_id("Folders/Rechnungen: 2026:7") == ("Folders/Rechnungen: 2026", 7)
    for bad in ["42", "INBOX:", "INBOX:abc", ":5"]:
        with pytest.raises(MailError):
            parse_id(bad)


def test_search_criteria():
    assert build_search_criteria().criteria == ["ALL"]
    q = build_search_criteria(von="amazon", seit=date(2026, 11, 1), bis=date(2026, 11, 15), nur_ungelesen=True)
    assert q.criteria == ["FROM", "amazon", "SINCE", date(2026, 11, 1), "BEFORE", date(2026, 11, 16), "UNSEEN"]
    assert q.post_filters == []


def test_search_criteria_umlaut_uses_ascii_fragment_and_post_filter():
    q = build_search_criteria(von="Jürgen", betreff="nächster Termin", text="ÄÖÜ")
    assert q.criteria == ["FROM", "rgen", "SUBJECT", "chster Termin"]
    assert q.post_filters == [("von", "Jürgen"), ("betreff", "nächster Termin"), ("text", "ÄÖÜ")]


def test_matches_post_filters():
    from proton_mcp.imap_client import matches_post_filters
    hdr = _mail("From: =?utf-8?q?J=C3=BCrgen?= <j@example.com>\nSubject: =?utf-8?q?N=C3=A4chster_Termin?=\n\n")
    assert matches_post_filters(hdr, "", [("von", "jürgen"), ("betreff", "nächster")])
    assert not matches_post_filters(hdr, "", [("betreff", "Bestätigung")])
    assert matches_post_filters(hdr, "Grüße aus Chemnitz", [("text", "grüße")])


def test_verify_fingerprint():
    import hashlib
    cert = b"fake-der"
    verify_fingerprint(cert, hashlib.sha256(cert).hexdigest())
    with pytest.raises(MailError):
        verify_fingerprint(cert, "00" * 32)
    with pytest.raises(MailError):
        verify_fingerprint(None, "00" * 32)


def test_summarize_headers():
    headers = b"From: =?utf-8?q?J=C3=BCrgen?= <j@example.com>\r\nSubject: Hallo\r\nDate: Sun, 15 Nov 2026 10:00:00 +0000\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n"
    s = summarize_headers("INBOX", 7, headers, (b"\\Seen",), None)
    assert s["id"] == "INBOX:7" and s["von"] == "Jürgen <j@example.com>"
    assert s["ungelesen"] is False and s["anhang_moeglich"] is True


def test_folder_sort_order():
    from proton_mcp.imap_client import folder_sort_key
    folders = [{"name": "Labels/x"}, {"name": "Trash", "typ": "Trash"}, {"name": "Folders/b"},
               {"name": "INBOX"}, {"name": "Sent", "typ": "Sent"}]
    assert [f["name"] for f in sorted(folders, key=folder_sort_key)] == ["INBOX", "Sent", "Trash", "Folders/b", "Labels/x"]


def test_message_ids():
    assert message_ids("<a@x> <b@y>") == ["a@x", "b@y"]
    assert message_ids(None) == []


# ---------- Konfiguration ----------

def test_settings_require_secrets(tmp_path):
    with pytest.raises(ConfigError):
        load_settings({})
    secret = tmp_path / "pw"
    secret.write_text("geheim\n")
    s = load_settings({"BRIDGE_USER": "u@pm.me", "BRIDGE_PASSWORD_FILE": str(secret), "BRIDGE_CERT_SHA256": "AB:CD"})
    assert s.bridge_password == "geheim" and s.bridge_cert_sha256 == "abcd"
    assert "geheim" not in repr(s)


# ---------- Audit / Rate Limit ----------

def test_rate_limiter_window():
    t = [0.0]
    rl = RateLimiter(2, window=60, clock=lambda: t[0])
    assert rl.allow() and rl.allow() and not rl.allow()
    t[0] = 61
    assert rl.allow()


def test_audited_logs_no_values_and_maps_errors(caplog):
    @audited(RateLimiter(10))
    async def tool(von=None):
        if von == "boom":
            raise MailError("sichtbarer Fehler")
        return {"treffer": [1, 2]}

    caplog.set_level("INFO")
    assert asyncio.run(tool(von="geheim@example.com")) == {"treffer": [1, 2]}
    assert "geheim" not in caplog.text and '"anzahl": 2' in caplog.text
    with pytest.raises(ToolError, match="sichtbarer Fehler"):
        asyncio.run(tool(von="boom"))


# ---------- Duplikate ----------

def test_dedupe_by_message_id():
    from proton_mcp.imap_client import dedupe_by_message_id
    unique, copies = dedupe_by_message_id([9, 8, 7, 6], {9: "a", 8: "b", 7: "a", 6: None})
    assert unique == [9, 8, 6] and copies == {9: 2, 8: 1, 6: 1}


# ---------- Optimierungs-Pipeline ----------

from proton_mcp.textclean import (collapse_repeats, optimize_text, remove_boilerplate, remove_invisible_chars,
                                  remove_separator_lines, remove_signature, shorten_urls)


def test_invisible_chars():
    assert remove_invisible_chars("Hal​lo͏­ Welt﻿") == "Hallo Welt"


def test_hidden_html_preheader_is_dropped():
    html = '<div style="display:none;max-height:0">Preheader-Spam<span>innen</span></div><p>Echter Text</p><img src="x"><br>Ende'
    assert html_to_text(html) == "Echter Text\n\nEnde"  # </p> + <br> = Absatz


def test_shorten_urls_keeps_short_clean_links():
    text = "Hier: https://example.com/a. Tracking <https://click.news.example.com/ls/click?upn=abcdefghijklmnopqrstuvwxyz0123456789>"
    assert shorten_urls(text) == "Hier: https://example.com/a. Tracking [Link: click.news.example.com]"


def test_signature_and_app_signatures():
    assert remove_signature("Hallo\nGruß\n-- \nMax Muster\nTel 123") == "Hallo\nGruß"
    assert remove_signature("Ok\nSent with Proton Mail secure email.") == "Ok"


def test_separators_and_repeats():
    assert remove_separator_lines("A\n-----\n=====\nB") == "A\nB"
    assert collapse_repeats("A\nA\n\nB\nB") == "A\n\nB"


def test_boilerplate_only_cuts_footer_in_last_third():
    body = "\n".join(["Im Browser anzeigen"] + [f"Inhalt {i}" for i in range(9)] + ["Abmelden | Impressum", "Firma GmbH"])
    assert remove_boilerplate(body) == "\n".join(f"Inhalt {i}" for i in range(9))
    early = "Datenschutz ist uns wichtig\n" + "\n".join(f"Inhalt {i}" for i in range(6))
    assert remove_boilerplate(early) == early


def test_footer_cut_only_for_automated_mails():
    body = "Hallo\nkurz\nwas zum Datenschutz"
    assert optimize_text(body, automated=False) == body
    assert optimize_text(body, automated=True) == "Hallo\nkurz"


def test_optimize_text_stats():
    stats = {}
    out = optimize_text("A​\n\n\n\n-----\nB   C", stats=stats)
    assert out == "A\n\nB C"
    assert stats["unsichtbare_zeichen"] == 1 and stats["trennlinien"] == 6


def test_prune_empty():
    from proton_mcp.server import prune_empty
    assert prune_empty({"a": [], "b": None, "c": "", "d": False, "e": 0, "f": [{"x": [], "y": 1}]}) == \
        {"d": False, "e": 0, "f": [{"y": 1}]}
