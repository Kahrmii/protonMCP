"""Protokollierung und Rate Limiting aller Tool-Aufrufe.

Geloggt werden nur Metadaten (Tool, Dauer, Erfolg, Anzahl Treffer, Namen der
übergebenen Parameter) – nie Suchbegriffe, Adressen oder Mailinhalte.
"""

from __future__ import annotations

import functools
import json
import logging
import time
from collections import deque
from typing import Any, Awaitable, Callable

from mcp.server.mcpserver.exceptions import ToolError

from .imap_client import MailError

log = logging.getLogger("proton_mcp.audit")


class RateLimiter:
    """Gleitendes Fenster: höchstens `limit` Aufrufe in `window` Sekunden."""

    def __init__(self, limit: int, window: float = 60.0, clock: Callable[[], float] = time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self._calls: deque[float] = deque()

    def allow(self) -> bool:
        now = self.clock()
        while self._calls and now - self._calls[0] >= self.window:
            self._calls.popleft()
        if len(self._calls) >= self.limit:
            return False
        self._calls.append(now)
        return True


def _count(result: Any) -> int | None:
    if isinstance(result, dict):
        if isinstance(result.get("erledigt"), int):
            return result["erledigt"]
        for key in ("treffer", "ordner", "nachrichten", "anhaenge", "dateien"):
            if isinstance(result.get(key), list):
                return len(result[key])
    if isinstance(result, list):
        return len(result)
    return None


def audited(limiter: RateLimiter) -> Callable:
    def decorator(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            entry: dict[str, Any] = {"tool": func.__name__,
                                     "params": sorted(k for k, v in kwargs.items() if v not in (None, False, ""))}
            start = time.perf_counter()
            if not limiter.allow():
                entry.update(ok=False, fehler="rate_limit")
                log.warning(json.dumps(entry))
                raise ToolError("Zu viele Anfragen in kurzer Zeit. Bitte in einer Minute erneut versuchen.")
            try:
                result = await func(*args, **kwargs)
            except MailError as exc:
                entry.update(ok=False, fehler="mail", dauer_ms=round((time.perf_counter() - start) * 1000))
                log.warning(json.dumps(entry))
                raise ToolError(str(exc)) from exc
            except ToolError:
                entry.update(ok=False, fehler="tool", dauer_ms=round((time.perf_counter() - start) * 1000))
                log.warning(json.dumps(entry))
                raise
            except Exception as exc:
                entry.update(ok=False, fehler=type(exc).__name__, dauer_ms=round((time.perf_counter() - start) * 1000))
                log.error(json.dumps(entry))
                raise ToolError("Interner Fehler beim Mailzugriff (Details im Server-Log).") from exc
            entry.update(ok=True, dauer_ms=round((time.perf_counter() - start) * 1000), anzahl=_count(result))
            log.info(json.dumps(entry))
            return result
        return wrapper
    return decorator
