"""Kleiner persistenter Zustand: Thread-Header für Antwort-Entwürfe.

Hintergrund: Proton speichert bei Entwürfen weder In-Reply-To noch References (die Bridge
entfernt bzw. ersetzt sie). Damit eine später gesendete Antwort beim Empfänger im richtigen
Verlauf landet, merkt sich der Server diese Header hier – nur Message-IDs, keine Inhalte.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

MAX_ENTRIES = 200


class ReplyThreading:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, self.path)  # atomar: nie eine halb geschriebene Datei

    def remember(self, draft_id: str, in_reply_to: str | None, references: list[str]) -> None:
        with self._lock:
            data = self._load()
            data[draft_id] = {"in_reply_to": in_reply_to, "references": references}
            if len(data) > MAX_ENTRIES:
                data = dict(list(data.items())[-MAX_ENTRIES:])
            self._save(data)

    def get(self, draft_id: str) -> tuple[str | None, list[str]]:
        with self._lock:
            entry = self._load().get(draft_id) or {}
        return entry.get("in_reply_to"), entry.get("references") or []

    def forget(self, draft_id: str) -> None:
        with self._lock:
            data = self._load()
            if data.pop(draft_id, None) is not None:
                self._save(data)
