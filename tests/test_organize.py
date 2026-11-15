"""Ordnen-Logik gegen einen Fake-IMAP-Client: prüft vor allem, dass nie endgültig gelöscht wird."""
from contextlib import contextmanager

import pytest

from proton_mcp.config import load_settings
from proton_mcp.imap_client import MailError, MailStore, group_ids, normalize_label, resolve_move_target

FOLDERS = {
    "INBOX": (), "Archive": (b"\\Archive",), "Trash": (b"\\Trash",), "Sent": (b"\\Sent",),
    "Drafts": (b"\\Drafts",), "All Mail": (b"\\All",), "Starred": (b"\\Flagged",), "Spam": (b"\\Junk",),
    "Folders/Rechnungen": (), "Labels/Wichtig": (),
}
# INBOX:5 und INBOX:7 sind Kopien (gleiche Message-ID). INBOX:8 ist eine Falle für die
# Teilstring-Suche der Bridge: "xabc@x" enthält "abc@x", ist aber eine andere Mail.
MSGIDS = {("All Mail", 900): "abc@x", ("INBOX", 5): "abc@x", ("INBOX", 6): "def@x", ("INBOX", 7): "abc@x",
          ("INBOX", 8): "xabc@x", ("Labels/Wichtig", 3): "abc@x"}


class FakeClient:
    def __init__(self):
        self.calls, self.selected = [], None

    def list_folders(self):
        return [(flags, b"/", name) for name, flags in FOLDERS.items()]

    def select_folder(self, folder, readonly=True):
        self.selected = folder
        self.calls.append(("select", folder, readonly))

    def fetch(self, uids, parts):
        return {u: {b"BODY[HEADER.FIELDS (MESSAGE-ID)]": f"Message-ID: <{MSGIDS[(self.selected, u)]}>\r\n\r\n".encode()}
                for u in uids if (self.selected, u) in MSGIDS}

    def search(self, criteria):
        mid = criteria[-1]
        return [u for (f, u), m in MSGIDS.items() if f == self.selected and mid in m]  # Teilstring wie die Bridge

    def __getattr__(self, name):  # add_flags, remove_flags, copy, move, expunge
        def record(*args):
            self.calls.append((name, self.selected, *args))
        return record


@pytest.fixture
def store(monkeypatch):
    s = MailStore(load_settings({"BRIDGE_USER": "u", "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00"}))
    fake = FakeClient()

    @contextmanager
    def connect():
        yield fake
    monkeypatch.setattr(s, "connect", connect)
    s.fake = fake
    return s


def ops(fake):
    return [c for c in fake.calls if c[0] != "select"]


def test_archive_moves_without_delete(store):
    target, n = store.move(["INBOX:5", "INBOX:6"], None, b"\\Archive")
    assert (target, n) == ("Archive", 3)  # Kopie INBOX:7 wird mitgenommen, INBOX:8 (Teilstring-Falle) nicht
    assert ops(store.fake) == [("move", "INBOX", [5, 6, 7], "Archive")]


def test_move_from_all_mail_resolves_real_folder(store):
    target, n = store.move(["All Mail:900"], "rechnungen")
    assert (target, n) == ("Folders/Rechnungen", 2)
    assert ops(store.fake) == [("move", "INBOX", [5, 7], "Folders/Rechnungen")]


def test_trash_only_moves(store):
    store.move(["INBOX:5"], None, b"\\Trash")
    assert all(c[0] == "move" for c in ops(store.fake))


def test_remove_label_expunges_only_in_label_folder(store):
    target, n = store.remove_label(["INBOX:5"], "Wichtig")
    assert (target, n) == ("Labels/Wichtig", 1)
    assert ops(store.fake) == [("add_flags", "Labels/Wichtig", [3], [b"\\Deleted"]), ("expunge", "Labels/Wichtig", [3])]


def test_add_label_copies(store):
    assert store.add_label(["INBOX:5"], "Wichtig") == ("Labels/Wichtig", 2)
    assert ops(store.fake) == [("copy", "INBOX", [5, 7], "Labels/Wichtig")]
    assert ("select", "INBOX", False) in store.fake.calls  # Bridge verlangt SELECT (nicht EXAMINE) für COPY
    with pytest.raises(MailError, match="Vorhandene Labels: Wichtig"):
        store.add_label(["INBOX:5"], "Gibtsnicht")


def test_set_seen(store):
    assert store.set_seen(["INBOX:5", "INBOX:5", "Spam:2"], True) == 3  # 5 + Kopie 7, dazu Spam:2
    assert ("select", "INBOX", False) in store.fake.calls


def test_no_delete_anywhere_in_move_paths(store):
    for args in [(["INBOX:5"], "Spam"), (["INBOX:5"], "Posteingang")]:
        store.move(*args)
    assert not [c for c in ops(store.fake) if c[0] in ("expunge", "add_flags", "delete_messages")]


@pytest.mark.parametrize("target,error", [("Trash", "in_papierkorb"), ("Sent", "nicht erlaubt"), ("All Mail", "nicht erlaubt"),
                                          ("Labels/Wichtig", "label_setzen"), ("Gibtsnicht", "Mögliche Ziele")])
def test_forbidden_move_targets(target, error):
    with pytest.raises(MailError, match=error):
        resolve_move_target(target, FOLDERS)


def test_helpers():
    assert normalize_label("Wichtig") == "Labels/Wichtig" == normalize_label("Labels/Wichtig")
    assert group_ids(["INBOX:1", "INBOX:2", "Spam:3"]) == {"INBOX": [1, 2], "Spam": [3]}
    with pytest.raises(MailError):
        group_ids([f"INBOX:{i}" for i in range(51)])
