"""Dateien aus GENAU EINEM freigegebenen Ordner als Anhang für Entwürfe.

Sicherheitsregeln:
  * Nur Dateinamen relativ zum Ordner – keine absoluten Pfade, kein '..', keine Laufwerksangaben.
  * Der aufgelöste Pfad (inkl. Symlinks/Verknüpfungen) muss im Ordner liegen.
  * Nur normale Dateien, keine versteckten Dateien, Größen- und Anzahl-Limits.
  * Claude bekommt nur Namen, Typ und Größe zu sehen – nie den Dateiinhalt.
  * Im Container ist der Ordner zusätzlich schreibgeschützt eingehängt.
"""

from __future__ import annotations

import mimetypes
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from .imap_client import MailError

MAX_LISTED = 200


@dataclass(frozen=True)
class AttachmentFile:
    name: str            # relativer Name, wie er Claude angezeigt wird (mit '/')
    path: Path
    size: int
    mime_type: str


def _mime(path: Path) -> str:
    return mimetypes.guess_type(path.name)[0] or "application/octet-stream"


def _is_hidden(rel: Path) -> bool:
    return any(part.startswith((".", "~$")) for part in rel.parts)


def _base(base_dir: str) -> Path:
    base = Path(base_dir)
    if not base_dir or not base.is_dir():
        raise MailError("Anhänge sind auf diesem Server nicht eingerichtet (Ordner fehlt).")
    return base.resolve()


def list_files(base_dir: str) -> list[dict]:
    base = _base(base_dir)
    result = []
    for path in sorted(base.rglob("*")):
        rel = path.relative_to(base)
        if _is_hidden(rel) or not path.is_file() or path.is_symlink():
            continue
        if not path.resolve().is_relative_to(base):
            continue
        result.append({"name": rel.as_posix(), "typ": _mime(path), "groesse_kb": max(1, round(path.stat().st_size / 1024))})
        if len(result) >= MAX_LISTED:
            break
    return result


def resolve_file(base_dir: str, name: str) -> AttachmentFile:
    base = _base(base_dir)
    raw = name.strip()
    # Sowohl Windows- als auch Unix-Schreibweisen prüfen: 'C:\x', '\\server\x', '/etc/x', '..\x'
    win, posix = PureWindowsPath(raw), PurePosixPath(raw.replace("\\", "/"))
    if not raw or win.drive or win.is_absolute() or posix.is_absolute() or ".." in posix.parts:
        raise MailError(f"Ungültiger Dateiname '{name}'. Nur Namen aus dateien_auflisten sind erlaubt.")
    rel = Path(*posix.parts)
    candidate = base / rel
    if _is_hidden(rel) or candidate.is_symlink():
        raise MailError(f"Datei '{name}' ist nicht freigegeben.")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(base) or not resolved.is_file():
        raise MailError(f"Datei '{name}' nicht gefunden. Verfügbare Dateien zeigt dateien_auflisten.")
    return AttachmentFile(rel.as_posix(), resolved, resolved.stat().st_size, _mime(resolved))


def resolve_files(base_dir: str, names: list[str], max_count: int, max_file_bytes: int, max_total_bytes: int) -> list[AttachmentFile]:
    if len(names) > max_count:
        raise MailError(f"Höchstens {max_count} Anhänge pro Entwurf.")
    files = [resolve_file(base_dir, n) for n in dict.fromkeys(names)]
    for f in files:
        if f.size > max_file_bytes:
            raise MailError(f"'{f.name}' ist zu groß (max. {max_file_bytes // (1024 * 1024)} MB pro Datei).")
    if sum(f.size for f in files) > max_total_bytes:
        raise MailError(f"Anhänge zusammen zu groß (max. {max_total_bytes // (1024 * 1024)} MB).")
    return files
