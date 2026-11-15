"""Lesender IMAP-Zugriff auf die Proton Mail Bridge.

Jeder Aufruf öffnet eine eigene, kurze Verbindung. Die Bridge läuft lokal,
das ist billig und vermeidet Probleme mit abgerissenen Langzeitverbindungen.
"""

from __future__ import annotations

import email
import hashlib
import hmac
import re
import ssl
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import date, datetime, timedelta
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parsedate_to_datetime
from typing import Iterator

from imapclient import IMAPClient

from .config import Settings

from .textclean import extract_body

# Obergrenzen für lokale Nachfilterung (Umlaut-Suche), damit eine Suche nicht das ganze Postfach lädt.
MAX_POSTFILTER_HEADERS = 2000
MAX_POSTFILTER_BODY = 300
# Duplikate werden unter den neuesten so vielen Treffern exakt erkannt; darüber ist "gesamt" ein Näherungswert.
MAX_DEDUPE = 1000
_MSGID_FETCH = "BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"

HEADER_FIELDS ="FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES CONTENT-TYPE"
_HEADER_FETCH = f"BODY.PEEK[HEADER.FIELDS ({HEADER_FIELDS})]"


class MailError(Exception):
    """Fehler, dessen Text dem Nutzer gezeigt werden darf."""


# ---------- reine Hilfsfunktionen (ohne Netzwerk, gut testbar) ----------

def make_id(folder: str, uid: int) -> str:
    return f"{folder}:{uid}"


def parse_id(mail_id: str) -> tuple[str, int]:
    folder, sep, uid = mail_id.rpartition(":")
    if not sep or not folder or not uid.isdigit():
        raise MailError(f"Ungültige Mail-ID '{mail_id}'. Erwartet wird z. B. 'INBOX:123' aus einer Suche.")
    return folder, int(uid)


@dataclass
class SearchQuery:
    criteria: list
    # (Feld, Begriff) – Begriffe mit Nicht-ASCII-Zeichen, die lokal nachgefiltert werden,
    # weil die Bridge-Suche Umlaute nicht findet.
    post_filters: list[tuple[str, str]] = dc_field(default_factory=list)


def ascii_fragment(term: str) -> str | None:
    """Längster zusammenhängender ASCII-Teil (mind. 3 Zeichen), z. B. 'nächster' -> 'chster'."""
    runs = [r.strip() for r in re.findall(r"[\x20-\x7e]+", term)]
    best = max(runs, key=len, default="")
    return best if len(best) >= 3 else None


def build_search_criteria(von: str | None = None, betreff: str | None = None, text: str | None = None,
                          seit: date | None = None, bis: date | None = None,
                          nur_ungelesen: bool = False) -> SearchQuery:
    q = SearchQuery(criteria=[])
    for key, field, value in (("FROM", "von", von), ("SUBJECT", "betreff", betreff), ("TEXT", "text", text)):
        if not value:
            continue
        if value.isascii():
            q.criteria += [key, value]
        else:
            q.post_filters.append((field, value))
            fragment = ascii_fragment(value)
            if fragment:
                q.criteria += [key, fragment]
    if seit:
        q.criteria += ["SINCE", seit]
    if bis:
        q.criteria += ["BEFORE", bis + timedelta(days=1)]  # IMAP BEFORE ist exklusiv
    if nur_ungelesen:
        q.criteria += ["UNSEEN"]
    if not q.criteria:
        q.criteria = ["ALL"]
    return q


def matches_post_filters(header_msg: EmailMessage, body_text: str, post_filters: list[tuple[str, str]]) -> bool:
    haystacks = {
        "von": str(header_msg.get("From") or ""),
        "betreff": str(header_msg.get("Subject") or ""),
        "text": f"{header_msg.get('Subject') or ''}\n{body_text}",
    }
    return all(term.casefold() in haystacks[field].casefold() for field, term in post_filters)


def verify_fingerprint(der_cert: bytes | None, expected_sha256: str) -> None:
    if not der_cert:
        raise MailError("Bridge hat kein TLS-Zertifikat geliefert.")
    actual = hashlib.sha256(der_cert).hexdigest()
    if not hmac.compare_digest(actual, expected_sha256):
        raise MailError("TLS-Zertifikat der Bridge passt nicht zum hinterlegten Fingerabdruck – Verbindung abgebrochen.")


def _addresses(value: str | None) -> list[str]:
    if not value:
        return []
    out = []
    for name, addr in getaddresses([value]):
        out.append(f"{name} <{addr}>" if name and addr else (addr or name))
    return out


def _date(msg: EmailMessage, fallback: datetime | None = None) -> str:
    try:
        dt = parsedate_to_datetime(msg["Date"]) if msg["Date"] else fallback
    except (TypeError, ValueError):
        dt = fallback
    if dt is None:
        return ""
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    return dt.strftime("%Y-%m-%d %H:%M")


def summarize_headers(folder: str, uid: int, header_bytes: bytes, flags: tuple, internal: datetime | None) -> dict:
    msg = email.message_from_bytes(header_bytes, policy=policy.default)
    ctype = (msg.get("Content-Type") or "").lower()
    return {
        "id": make_id(folder, uid),
        "datum": _date(msg, internal),
        "von": ", ".join(_addresses(msg.get("From"))),
        "betreff": " ".join(str(msg.get("Subject") or "(kein Betreff)").split()),
        "ungelesen": b"\\Seen" not in flags,
        "anhang_moeglich": "multipart/mixed" in ctype,
    }


_SPECIAL_ORDER = ["Drafts", "Sent", "Archive", "Flagged", "Junk", "Trash", "All"]


def folder_sort_key(entry: dict) -> tuple:
    """INBOX zuerst, dann Systemordner, dann eigene Ordner, dann Labels."""
    name = entry["name"]
    if name.upper() == "INBOX":
        return (0, 0, "")
    if "typ" in entry:
        typ = entry["typ"]
        return (1, _SPECIAL_ORDER.index(typ) if typ in _SPECIAL_ORDER else 99, name)
    if name.startswith("Labels/"):
        return (3, 0, name.lower())
    return (2, 0, name.lower())


def dedupe_by_message_id(uids: list[int], id_map: dict[int, str | None]) -> tuple[list[int], dict[int, int]]:
    """Behält pro Message-ID die erste UID (Reihenfolge bleibt), zählt die Kopien."""
    first: dict[str, int] = {}
    unique: list[int] = []
    copies: dict[int, int] = {}
    for uid in uids:
        mid = id_map.get(uid)
        if mid and mid in first:
            copies[first[mid]] += 1
            continue
        if mid:
            first[mid] = uid
        unique.append(uid)
        copies[uid] = 1
    return unique, copies


def message_ids(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip("<>") for part in value.replace(",", " ").split() if "@" in part]


# ---------- Netzwerkzugriff ----------

class MailStore:
    def __init__(self, settings: Settings):
        self.s = settings

    def _ssl_context(self) -> ssl.SSLContext:
        # Die Bridge nutzt ein selbstsigniertes Zertifikat. Statt der CA-Kette
        # prüfen wir unten den exakten Fingerabdruck (Certificate Pinning) –
        # das ist strenger als normale CA-Prüfung.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    @contextmanager
    def connect(self) -> Iterator[IMAPClient]:
        try:
            client = IMAPClient(self.s.bridge_host, port=self.s.bridge_imap_port, ssl=False, timeout=30)
        except OSError as exc:
            raise MailError("Proton Mail Bridge nicht erreichbar. Läuft die Bridge?") from exc
        try:
            client.starttls(self._ssl_context())
            verify_fingerprint(client.socket().getpeercert(binary_form=True), self.s.bridge_cert_sha256)
            try:
                client.login(self.s.bridge_user, self.s.bridge_password)
            except IMAPClient.Error as exc:
                raise MailError("Anmeldung an der Bridge fehlgeschlagen (Bridge-Benutzer/-Passwort prüfen).") from exc
            yield client
        finally:
            try:
                client.logout()
            except Exception:
                pass

    @staticmethod
    def _select(client: IMAPClient, folder: str, readonly: bool = True) -> None:
        try:
            client.select_folder(folder, readonly=readonly)
        except IMAPClient.Error as exc:
            raise MailError(f"Ordner '{folder}' nicht gefunden. Nutze ordner_auflisten für gültige Namen.") from exc

    @staticmethod
    def _find_special(client: IMAPClient, flag: bytes, fallback: str) -> str:
        for flags, _delim, name in client.list_folders():
            if flag in flags:
                return name
        return fallback

    def list_folders(self) -> list[dict]:
        with self.connect() as c:
            result = []
            for flags, _delim, name in c.list_folders():
                if b"\\Noselect" in flags:
                    continue
                status = c.folder_status(name, ["MESSAGES", "UNSEEN"])
                special = next((f.decode().lstrip("\\") for f in flags
                                if f in (b"\\Inbox", b"\\Sent", b"\\Drafts", b"\\Trash", b"\\Junk",
                                         b"\\Archive", b"\\All", b"\\Flagged")), None)
                entry = {"name": name, "anzahl": status[b"MESSAGES"], "ungelesen": status[b"UNSEEN"]}
                if special:
                    entry["typ"] = special
                result.append(entry)
            return sorted(result, key=folder_sort_key)

    def search(self, folder: str, query: SearchQuery, limit: int) -> tuple[list[dict], int]:
        with self.connect() as c:
            if folder.lower() in {"alle", "all", "all mail"}:
                folder = self._find_special(c, b"\\All", "All Mail")
            self._select(c, folder)
            # Nach Eingangsdatum sortieren: UIDs sind NICHT chronologisch (z. B. nach einem Bridge-Neu-Sync).
            uids = self._newest_first(c, c.search(query.criteria))
            if query.post_filters:
                uids = self._post_filter(c, uids, query.post_filters)
            # Kopien mit gleicher Message-ID (z. B. durch Gmail-Import) zu einem Treffer zusammenfassen.
            window = uids[:MAX_DEDUPE]
            unique, copies = dedupe_by_message_id(window, self._message_id_map(c, window))
            total = len(unique) + len(uids) - len(window)
            chosen = unique[:limit]
            if not chosen:
                return [], 0
            data = c.fetch(chosen, ["FLAGS", "INTERNALDATE", _HEADER_FETCH])
            items = []
            for uid in chosen:
                if uid not in data:
                    continue
                item = summarize_headers(folder, uid, _header_bytes(data[uid]), data[uid].get(b"FLAGS", ()),
                                         data[uid].get(b"INTERNALDATE"))
                if copies.get(uid, 1) > 1:
                    item["kopien"] = copies[uid]
                items.append(item)
            return items, total  # Reihenfolge von _newest_first bleibt erhalten

    @staticmethod
    def _newest_first(c: IMAPClient, uids: list[int]) -> list[int]:
        """Sortiert UIDs nach INTERNALDATE absteigend (die Bridge kann kein IMAP SORT)."""
        dates: dict[int, datetime] = {}
        for i in range(0, len(uids), 1000):
            for uid, item in c.fetch(uids[i:i + 1000], ["INTERNALDATE"]).items():
                dates[uid] = item.get(b"INTERNALDATE") or datetime.min
        return sorted(uids, key=lambda u: (dates.get(u, datetime.min), u), reverse=True)

    @staticmethod
    def _message_id_map(c: IMAPClient, uids: list[int]) -> dict[int, str | None]:
        """UID -> Message-ID für den aktuell ausgewählten Ordner (in Blöcken geholt)."""
        result: dict[int, str | None] = {}
        for i in range(0, len(uids), 500):
            data = c.fetch(uids[i:i + 500], [_MSGID_FETCH])
            for uid, item in data.items():
                ids = message_ids(email.message_from_bytes(_header_bytes(item), policy=policy.default).get("Message-ID"))
                result[uid] = ids[0] if ids else None
        return result

    @staticmethod
    def _post_filter(c: IMAPClient, uids: list[int], post_filters: list[tuple[str, str]]) -> list[int]:
        """Filtert Kandidaten lokal nach dekodiertem Text (für Umlaut-Suchen)."""
        needs_body = any(f == "text" for f, _ in post_filters)
        candidates = uids[:MAX_POSTFILTER_BODY if needs_body else MAX_POSTFILTER_HEADERS]
        if not candidates:
            return []
        parts = ["BODY.PEEK[]"] if needs_body else [_HEADER_FETCH]
        data = c.fetch(candidates, parts)
        kept = []
        for uid in candidates:
            if uid not in data:
                continue
            if needs_body:
                msg = email.message_from_bytes(data[uid][b"BODY[]"], policy=policy.default)
                body = extract_body(msg)
            else:
                msg = email.message_from_bytes(_header_bytes(data[uid]), policy=policy.default)
                body = ""
            if matches_post_filters(msg, body, post_filters):
                kept.append(uid)
        return kept

    def fetch_message(self, folder: str, uid: int) -> tuple[EmailMessage, tuple, datetime | None]:
        with self.connect() as c:
            self._select(c, folder)
            data = c.fetch([uid], ["FLAGS", "INTERNALDATE", "BODY.PEEK[]"])  # PEEK: nicht als gelesen markieren
            if uid not in data:
                raise MailError(f"Mail {make_id(folder, uid)} nicht gefunden (evtl. verschoben).")
            raw = data[uid][b"BODY[]"]
            msg = email.message_from_bytes(raw, policy=policy.default)
            return msg, data[uid].get(b"FLAGS", ()), data[uid].get(b"INTERNALDATE")

    def fetch_thread(self, folder: str, uid: int, limit: int) -> list[tuple[str, EmailMessage, tuple]]:
        """Sucht alle Mails derselben Konversation über Message-ID/References in 'All Mail'."""
        with self.connect() as c:
            self._select(c, folder)
            head = c.fetch([uid], [_HEADER_FETCH])
            if uid not in head:
                raise MailError(f"Mail {make_id(folder, uid)} nicht gefunden (evtl. verschoben).")
            h = email.message_from_bytes(_header_bytes(head[uid]), policy=policy.default)
            refs = message_ids(h.get("References"))
            chain = list(dict.fromkeys(refs + message_ids(h.get("In-Reply-To")) + message_ids(h.get("Message-ID"))))
            if not chain:
                msg, flags, _ = self._fetch_full(c, folder, uid)
                return [(make_id(folder, uid), msg, flags)]

            all_mail = self._find_special(c, b"\\All", "All Mail")
            self._select(c, all_mail)
            found: set[int] = set()
            found.update(c.search(["HEADER", "References", chain[0]]))
            for mid in chain[-30:]:
                found.update(c.search(["HEADER", "Message-ID", mid]))
            uids = sorted(found)[-limit:]
            data = c.fetch(uids, ["FLAGS", "BODY.PEEK[]"]) if uids else {}
            result, seen_ids = [], set()
            for u in uids:
                if u in data:
                    msg = email.message_from_bytes(data[u][b"BODY[]"], policy=policy.default)
                    mid = (message_ids(msg.get("Message-ID")) or [None])[0]
                    if mid and mid in seen_ids:
                        continue  # Kopie derselben Mail (z. B. Gmail-Import) nur einmal zeigen
                    seen_ids.add(mid)
                    result.append((make_id(all_mail, u), msg, data[u].get(b"FLAGS", ())))
            result.sort(key=lambda item: _date(item[1]))
            return result

    def _fetch_full(self, c: IMAPClient, folder: str, uid: int):
        data = c.fetch([uid], ["FLAGS", "INTERNALDATE", "BODY.PEEK[]"])
        msg = email.message_from_bytes(data[uid][b"BODY[]"], policy=policy.default)
        return msg, data[uid].get(b"FLAGS", ()), data[uid].get(b"INTERNALDATE")


    # ---------- Ordnen (schreibend) ----------
    #
    # Sicherheitsregel: Es gibt hier KEINEN Weg, eine Mail endgültig zu löschen.
    # \Deleted + EXPUNGE wird ausschließlich in Label-Ordnern ('Labels/...') benutzt –
    # dort entfernt die Bridge nur das Label, die Mail selbst bleibt erhalten.

    def _folders(self, c: IMAPClient) -> dict[str, tuple]:
        return {name: flags for flags, _d, name in c.list_folders() if b"\\Noselect" not in flags}

    def _message_id(self, c: IMAPClient, folder: str, uid: int) -> str:
        self._select(c, folder)
        data = c.fetch([uid], ["BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"])
        if uid not in data:
            raise MailError(f"Mail {make_id(folder, uid)} nicht gefunden (evtl. schon verschoben – bitte neu suchen).")
        ids = message_ids(email.message_from_bytes(_header_bytes(data[uid]), policy=policy.default).get("Message-ID"))
        if not ids:
            raise MailError(f"Mail {make_id(folder, uid)} hat keine Message-ID und kann hier nicht zugeordnet werden.")
        return ids[0]

    def _find_by_message_id(self, c: IMAPClient, folder: str, msgid: str) -> list[int]:
        """Exakte Treffer: IMAP-HEADER-Suche ist eine Teilstring-Suche ('1@a' fände auch '21@a'),
        deshalb wird die Message-ID jedes Treffers nachgeprüft."""
        self._select(c, folder)
        hits = c.search(["HEADER", "Message-ID", msgid])
        if not hits:
            return []
        id_map = self._message_id_map(c, hits)
        return [u for u in hits if id_map.get(u) == msgid]

    def _with_copies(self, c: IMAPClient, folder: str, uids: list[int]) -> list[int]:
        """Ergänzt alle Kopien (gleiche Message-ID) im selben Ordner, damit z. B. Archivieren
        nicht eine Import-Kopie im Posteingang zurücklässt."""
        self._select(c, folder)
        result = set(uids)
        for mid in {m for m in self._message_id_map(c, uids).values() if m}:
            result.update(self._find_by_message_id(c, folder, mid))
        return sorted(result)

    def _resolve_real_folder(self, c: IMAPClient, folders: dict[str, tuple], folder: str, uid: int) -> tuple[str, int]:
        """IDs aus 'All Mail' auf den echten Ordner abbilden (aus 'All Mail' kann man nicht verschieben)."""
        if not is_virtual_folder(folder, folders.get(folder, ())):
            return folder, uid
        msgid = self._message_id(c, folder, uid)
        for name, flags in sorted(folders.items(), key=lambda kv: (kv[0].upper() != "INBOX", kv[0])):
            if is_virtual_folder(name, flags):
                continue
            found = self._find_by_message_id(c, name, msgid)
            if found:
                return name, found[0]
        raise MailError(f"Echter Ordner für {make_id(folder, uid)} nicht gefunden.")

    def set_seen(self, mail_ids: list[str], seen: bool) -> int:
        with self.connect() as c:
            done = 0
            for folder, uids in group_ids(mail_ids).items():
                uids = self._with_copies(c, folder, uids)
                self._select(c, folder, readonly=False)
                (c.add_flags if seen else c.remove_flags)(uids, [b"\\Seen"])
                done += len(uids)
            return done

    def add_label(self, mail_ids: list[str], label: str) -> tuple[str, int]:
        with self.connect() as c:
            target = self._existing_label(c, label)
            done = 0
            for folder, uids in group_ids(mail_ids).items():
                uids = self._with_copies(c, folder, uids)
                # Die Bridge erlaubt COPY nur aus einem beschreibbar geöffneten Ordner (SELECT statt EXAMINE).
                self._select(c, folder, readonly=False)
                c.copy(uids, target)  # COPY in einen Label-Ordner = Label setzen
                done += len(uids)
            return target, done

    def remove_label(self, mail_ids: list[str], label: str) -> tuple[str, int]:
        with self.connect() as c:
            target = self._existing_label(c, label)
            label_uids: list[int] = []
            for folder, uids in group_ids(mail_ids).items():
                if folder == target:
                    label_uids += uids
                    continue
                for uid in uids:
                    label_uids += self._find_by_message_id(c, target, self._message_id(c, folder, uid))
            label_uids = sorted(set(label_uids))
            if not label_uids:
                return target, 0
            assert_label_folder(target)
            self._select(c, target, readonly=False)
            c.add_flags(label_uids, [b"\\Deleted"])
            c.expunge(label_uids)  # UID EXPUNGE nur für diese UIDs, nur im Label-Ordner
            return target, len(label_uids)

    def _existing_label(self, c: IMAPClient, label: str) -> str:
        target = normalize_label(label)
        folders = self._folders(c)
        if target not in folders:
            names = ", ".join(n.removeprefix("Labels/") for n in folders if n.startswith("Labels/")) or "keine"
            raise MailError(f"Label '{label}' existiert nicht. Vorhandene Labels: {names}.")
        return target

    def move(self, mail_ids: list[str], target: str | None = None, special: bytes | None = None) -> tuple[str, int]:
        with self.connect() as c:
            folders = self._folders(c)
            if special:
                target = next((n for n, f in folders.items() if special in f), None)
                if not target:
                    raise MailError("Zielordner im Postfach nicht gefunden.")
            else:
                target = resolve_move_target(target or "", folders)
            grouped: dict[str, list[int]] = {}
            for folder, uids in group_ids(mail_ids).items():
                for uid in uids:
                    real_folder, real_uid = self._resolve_real_folder(c, folders, folder, uid)
                    grouped.setdefault(real_folder, []).append(real_uid)
            done = 0
            for folder, uids in grouped.items():
                if folder == target:
                    continue
                uids = self._with_copies(c, folder, uids)
                self._select(c, folder, readonly=False)
                c.move(uids, target)  # IMAP MOVE: atomar, ohne \Deleted/EXPUNGE
                done += len(uids)
            return target, done

    # ---------- Entwürfe & Empfängerprüfung ----------

    def append_draft(self, msg: EmailMessage) -> str:
        """Legt eine Mail als Entwurf im Ordner 'Entwürfe' ab und liefert ihre ID."""
        with self.connect() as c:
            drafts = self._find_special(c, b"\\Drafts", "Drafts")
            response = c.append(drafts, msg.as_bytes(), flags=[b"\\Draft", b"\\Seen"])
            match = re.search(rb"APPENDUID \d+ (\d+)", response if isinstance(response, bytes) else str(response).encode())
            if match:
                return make_id(drafts, int(match.group(1)))
            found = self._find_by_message_id(c, drafts, message_ids(msg["Message-ID"])[0])
            if not found:
                raise MailError("Entwurf wurde gespeichert, aber nicht wiedergefunden.")
            return make_id(drafts, found[-1])

    def fetch_draft(self, draft_id: str) -> EmailMessage:
        """Lädt einen Entwurf. Nur IDs aus dem Entwürfe-Ordner sind erlaubt."""
        folder, uid = parse_id(draft_id)
        with self.connect() as c:
            if folder != self._find_special(c, b"\\Drafts", "Drafts"):
                raise MailError("Nur Entwürfe (IDs aus dem Ordner 'Drafts') können gesendet werden.")
        msg, _flags, _internal = self.fetch_message(folder, uid)
        return msg

    def is_known_address(self, address: str) -> bool:
        """Gab es schon Mailverkehr mit dieser Adresse? Absender oder Reply-To irgendwo im Postfach
        (Reply-To z. B. bei Proton-Pass-Aliasen) oder Empfänger in 'Gesendet'."""
        address = address.lower()
        with self.connect() as c:
            all_mail = self._find_special(c, b"\\All", "All Mail")
            sent = self._find_special(c, b"\\Sent", "Sent")
            # (Ordner, IMAP-Suchkriterium, Header-Name)
            checks = [(all_mail, ["FROM", address], "From"),
                      (all_mail, ["HEADER", "Reply-To", address], "Reply-To"),
                      (sent, ["TO", address], "To"),
                      (sent, ["CC", address], "Cc")]
            for folder, criteria, header in checks:
                self._select(c, folder)
                hits = c.search(criteria)[-20:]
                if not hits:
                    continue
                # IMAP-Suche ist Teilstring-basiert ('max@a.de' passt auch zu 'xmax@a.de') -> exakt nachprüfen
                data = c.fetch(hits, [f"BODY.PEEK[HEADER.FIELDS ({header.upper()})]"])
                for item in data.values():
                    parsed = email.message_from_bytes(_header_bytes(item), policy=policy.default)
                    if address in [a.lower() for _n, a in getaddresses([str(parsed.get(header) or "")])]:
                        return True
            return False


MAX_IDS_PER_CALL = 50
_VIRTUAL_FLAGS = (b"\\All", b"\\Flagged")
_FORBIDDEN_MOVE_FLAGS = {b"\\All": "Alle Mails", b"\\Flagged": "Markiert", b"\\Drafts": "Entwürfe",
                         b"\\Sent": "Gesendet", b"\\Trash": "Papierkorb (dafür in_papierkorb nutzen)"}


def is_virtual_folder(name: str, flags: tuple) -> bool:
    """Sammelordner, die keine echte Ablage sind: All Mail, Starred und Labels."""
    return name.startswith("Labels/") or any(f in flags for f in _VIRTUAL_FLAGS)


def normalize_label(label: str) -> str:
    label = label.strip().strip("/")
    if not label:
        raise MailError("Label-Name fehlt.")
    return label if label.startswith("Labels/") else f"Labels/{label}"


def assert_label_folder(folder: str) -> None:
    if not folder.startswith("Labels/"):
        raise MailError("Sicherheitsstopp: Entfernen ist nur in Label-Ordnern erlaubt.")


def group_ids(mail_ids: list[str]) -> dict[str, list[int]]:
    if not mail_ids:
        raise MailError("Keine Mail-IDs angegeben.")
    if len(mail_ids) > MAX_IDS_PER_CALL:
        raise MailError(f"Höchstens {MAX_IDS_PER_CALL} Mails pro Aufruf.")
    grouped: dict[str, list[int]] = {}
    for mail_id in dict.fromkeys(mail_ids):
        folder, uid = parse_id(mail_id)
        grouped.setdefault(folder, []).append(uid)
    return grouped


def resolve_move_target(target: str, folders: dict[str, tuple]) -> str:
    """Findet den Zielordner (auch ohne 'Folders/'-Präfix, Groß/klein egal) und prüft, ob er erlaubt ist."""
    wanted = target.strip().strip("/")
    by_lower = {n.lower(): n for n in folders}
    name = by_lower.get(wanted.lower()) or by_lower.get(f"folders/{wanted}".lower())
    if wanted.lower() in {"posteingang", "inbox"}:
        name = by_lower.get("inbox")
    if not name:
        options = ", ".join(n for n, f in folders.items() if not is_virtual_folder(n, f)
                            and not any(x in f for x in _FORBIDDEN_MOVE_FLAGS))
        raise MailError(f"Zielordner '{target}' nicht gefunden. Mögliche Ziele: {options}.")
    if name.startswith("Labels/"):
        raise MailError("Labels sind keine Ordner – dafür label_setzen nutzen.")
    for flag, label in _FORBIDDEN_MOVE_FLAGS.items():
        if flag in folders[name]:
            raise MailError(f"Verschieben nach '{label}' ist nicht erlaubt.")
    return name


def _header_bytes(item: dict) -> bytes:
    for key, value in item.items():
        if key.startswith(b"BODY[HEADER"):
            return value
    return b""


def describe_message(mail_id: str, msg: EmailMessage, flags: tuple, internal: datetime | None = None) -> dict:
    return {
        "id": mail_id,
        "datum": _date(msg, internal),
        "von": ", ".join(_addresses(msg.get("From"))),
        "an": _addresses(msg.get("To")),
        "cc": _addresses(msg.get("Cc")),
        "betreff": " ".join(str(msg.get("Subject") or "(kein Betreff)").split()),
        "ungelesen": b"\\Seen" not in flags,
    }
