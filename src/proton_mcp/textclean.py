"""Mailinhalte in kompakten, bereinigten Text umwandeln.

Die Optimierung läuft als Pipeline aus kleinen, benannten Schritten (OPTIMIZE_STEPS).
So lässt sich für jeden Schritt messen, wie viel er einspart
(siehe scripts/measure_optimization.py). Das Postfach selbst wird nie verändert.
"""

from __future__ import annotations

import re
from email.message import EmailMessage
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urlsplit

# ---------- HTML -> Text ----------

_BLOCK_TAGS = {"p", "div", "br", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6",
               "ul", "ol", "blockquote", "section", "article", "header", "footer", "hr"}
_SKIP_TAGS = {"script", "style", "head", "title", "noscript", "template"}
_VOID_TAGS = {"br", "hr", "img", "meta", "link", "input", "area", "base", "col", "embed", "source", "wbr"}
# Unsichtbare Elemente: Newsletter verstecken hier "Preheader"-Text und Tracking-Füllzeichen.
_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|max-height\s*:\s*0|font-size\s*:\s*0|"
                           r"mso-hide\s*:\s*all|opacity\s*:\s*0(?![.\d])", re.IGNORECASE)


def _is_hidden(attrs: list[tuple[str, str | None]]) -> bool:
    attr = {k.lower(): (v or "") for k, v in attrs}
    return "hidden" in attr or attr.get("aria-hidden") == "true" or bool(_HIDDEN_STYLE.search(attr.get("style", "")))


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_tag: str | None = None
        self._skip_nesting = 0

    def handle_starttag(self, tag, attrs):
        if self._skip_tag:
            if tag == self._skip_tag:
                self._skip_nesting += 1
            return
        if tag in _VOID_TAGS:
            if tag in ("br", "hr"):
                self.parts.append("\n")
            return
        if tag in _SKIP_TAGS or _is_hidden(attrs):
            self._skip_tag, self._skip_nesting = tag, 1
        elif tag == "li":
            self.parts.append("\n• ")
        elif tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if self._skip_tag:
            if tag == self._skip_tag:
                self._skip_nesting -= 1
                if self._skip_nesting == 0:
                    self._skip_tag = None
            return
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip_tag:
            self.parts.append(data)


def html_to_text(html: str) -> str:
    parser = _TextExtractor()
    parser.feed(html)
    parser.close()
    return normalize_whitespace("".join(parser.parts))


# ---------- Optimierungs-Schritte (jeweils str -> str) ----------

# Unsichtbare Zeichen: Zero-Width-Zeichen, weiches Trennzeichen, Combining Grapheme Joiner,
# Richtungsmarker, Hangul-Füller. Newsletter füllen damit Vorschauzeilen auf.
_INVISIBLE = re.compile("[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮"
                        "⁠-⁤⁪-⁯ㅤ﻿ﾠ]")


def remove_invisible_chars(text: str) -> str:
    return _INVISIBLE.sub("", text)


def normalize_whitespace(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\xa0", " ").replace("\t", " ")
    lines = [re.sub(r"[  -   　]+", " ", line).strip() for line in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


_SIGNATURE_DELIMITER = re.compile(r"^-- ?$")
_STANDARD_SIGNATURES = re.compile(
    r"^(Sent with Proton Mail.*|Gesendet mit Proton Mail.*|Von meinem i(Phone|Pad) gesendet|Sent from my i(Phone|Pad)|"
    r"Gesendet von (meinem )?(Outlook|Mail) für .*|Get Outlook for .*|Diese Nachricht wurde von meinem .* gesendet\.?)$",
    re.IGNORECASE)


def remove_signature(text: str) -> str:
    """Schneidet ab dem Standard-Signaturtrenner '-- ' ab und entfernt App-Standardsignaturen."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if i > 0 and _SIGNATURE_DELIMITER.match(line):
            lines = lines[:i]
            break
    return "\n".join(line for line in lines if not _STANDARD_SIGNATURES.match(line.strip()))


_URL = re.compile(r"<?(https?://[^\s<>\"'\])]+)>?")
MAX_URL_CHARS = 60


def shorten_urls(text: str) -> str:
    """Lange (meist Tracking-)Links -> '[Link: domain]'. Kurze, saubere Links bleiben erhalten."""
    def repl(m: re.Match) -> str:
        url = m.group(1).rstrip(".,;:!?")
        trailing = m.group(1)[len(url):]
        if len(url) <= MAX_URL_CHARS and "?" not in url:
            return url + trailing
        host = urlsplit(url).hostname or "?"
        return f"[Link: {host.removeprefix('www.')}]{trailing}"
    return _URL.sub(repl, text)


_IMAGE_PLACEHOLDER = re.compile(r"\[(image|bild|cid|img)[^\]]*\]", re.IGNORECASE)


def remove_image_placeholders(text: str) -> str:
    return _IMAGE_PLACEHOLDER.sub("", text)


_SEPARATOR_LINE = re.compile(r"^[\s\-=_*~#•·.|+]{3,}$")


def remove_separator_lines(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if not _SEPARATOR_LINE.match(line))


_TOP_BOILERPLATE = re.compile(r"(im browser (an)?(zeigen|öffnen|ansehen)|view (this email )?in (your )?browser|"
                              r"webversion|online (ansehen|lesen|version)|e-mail wird nicht (richtig|korrekt) angezeigt|"
                              r"having trouble viewing)", re.IGNORECASE)
_FOOTER_START = re.compile(r"(abmelden|abbestellen|unsubscribe|newsletter (ab|kündigen)|abonnement (beenden|verwalten)|"
                           r"you (are )?receiv(ed|ing) this|sie erhalten diese|diese e-mail wurde (an|automatisch)|"
                           r"this email was sent to|e-mail-einstellungen|manage (your )?preferences|"
                           r"impressum|datenschutz(erklärung|hinweise)?\b|privacy policy|all rights reserved|"
                           r"alle rechte vorbehalten|registergericht|handelsregister|ust-?id|geschäftsführer)", re.IGNORECASE)


def remove_boilerplate(text: str) -> str:
    """Entfernt 'Im Browser anzeigen'-Zeilen oben und den typischen Newsletter-Fußbereich
    (Abmelden, Impressum, Datenschutz …) – aber nur im letzten Drittel der Mail."""
    lines = [line for line in text.split("\n") if not (len(line) < 120 and _TOP_BOILERPLATE.search(line))]
    start_zone = int(len(lines) * 2 / 3)
    for i in range(start_zone, len(lines)):
        if _FOOTER_START.search(lines[i]):
            return "\n".join(lines[:i])
    return "\n".join(lines)


def collapse_repeats(text: str) -> str:
    """Direkt aufeinanderfolgende identische Zeilen nur einmal behalten."""
    out: list[str] = []
    for line in text.split("\n"):
        if line.strip() and out and line.strip() == out[-1].strip():
            continue
        out.append(line)
    return "\n".join(out)


# (Name, Funktion, nur bei automatisch versendeten Mails?)
OPTIMIZE_STEPS: list[tuple[str, Callable[[str], str], bool]] = [
    ("unsichtbare_zeichen", remove_invisible_chars, False),
    ("signatur", remove_signature, False),
    ("links_kuerzen", shorten_urls, False),
    ("bild_platzhalter", remove_image_placeholders, False),
    ("trennlinien", remove_separator_lines, False),
    ("boilerplate", remove_boilerplate, True),   # könnte bei persönlichen Mails Inhalt treffen
    ("wiederholungen", collapse_repeats, False),
    ("leerraum", normalize_whitespace, False),
]


_AUTOMATED_SENDER = re.compile(r"no-?reply|do-?not-?reply|newsletter|notification|benachrichtigung|mailer-daemon|"
                               r"(^|[<\s])(info|news|service|support|kundenservice|team|hallo|hello)@", re.IGNORECASE)


def is_automated(msg: EmailMessage) -> bool:
    """Newsletter und automatisch versendete Mails (Benachrichtigungen, Shops, Behördenportale)."""
    precedence = str(msg.get("Precedence") or "").lower()
    auto_submitted = str(msg.get("Auto-Submitted") or "no").lower()
    return (bool(msg.get("List-Unsubscribe")) or bool(msg.get("List-Id")) or precedence in {"bulk", "list", "junk"}
            or auto_submitted != "no" or bool(_AUTOMATED_SENDER.search(str(msg.get("From") or ""))))


def optimize_text(text: str, automated: bool = False, stats: dict[str, int] | None = None) -> str:
    """Führt die Optimierungsschritte aus. Optional: eingesparte Zeichen pro Schritt in `stats`."""
    for name, step, automated_only in OPTIMIZE_STEPS:
        if automated_only and not automated:
            continue
        before = len(text)
        text = step(text)
        if stats is not None:
            stats[name] = stats.get(name, 0) + before - len(text)
    return text


# ---------- Zitate & Kürzen ----------

# Typische Einleitungen zitierter Antworten; ab hier wird abgeschnitten.
_REPLY_MARKERS = [
    re.compile(r"^\s*Am .{3,120} schrieb .{1,120}:\s*$", re.IGNORECASE),
    re.compile(r"^\s*On .{3,120} wrote:\s*$", re.IGNORECASE),
    re.compile(r"^\s*-{2,}\s*(Original Message|Ursprüngliche Nachricht|Forwarded message|Weitergeleitete Nachricht)\s*-{2,}", re.IGNORECASE),
    re.compile(r"^\s*(Von|From):\s.+$"),
]


def strip_quotes(text: str) -> str:
    """Entfernt zitierten Verlauf (Zeilen mit '>' und alles ab einer Antwort-Einleitung)."""
    kept: list[str] = []
    for line in text.split("\n"):
        if kept and any(m.match(line) for m in _REPLY_MARKERS):
            break
        if line.lstrip().startswith(">"):
            continue
        kept.append(line)
    return normalize_whitespace("\n".join(kept))


def truncate(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    cut = text[:max_chars]
    space = cut.rfind(" ")
    if space > max_chars * 0.8:
        cut = cut[:space]
    return cut.rstrip() + " … [gekürzt]", True


# ---------- Mailteile ----------

def raw_body(msg: EmailMessage) -> tuple[str, str]:
    """Rohinhalt des bevorzugten Textteils und sein Subtyp ('plain'/'html')."""
    part = msg.get_body(preferencelist=("plain", "html"))
    if part is None:
        return "", "plain"
    try:
        content = part.get_content()
    except (LookupError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", errors="replace")
    return content, part.get_content_subtype()


def extract_body(msg: EmailMessage) -> str:
    """Bevorzugt text/plain, sonst HTML in Text umgewandelt."""
    content, subtype = raw_body(msg)
    return html_to_text(content) if subtype == "html" else normalize_whitespace(content)


def list_attachments(msg: EmailMessage) -> list[dict]:
    result = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        result.append({
            "name": part.get_filename() or "(ohne Namen)",
            "typ": part.get_content_type(),
            "groesse_kb": max(1, round(len(payload) / 1024)),
        })
    return result
