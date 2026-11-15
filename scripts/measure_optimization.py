"""Misst, wie viel die Text-Optimierung an echten Mails einspart.

Gibt NUR Zahlen aus (Zeichen pro Stufe und Schritt), nie Mailinhalte.
Aufruf (im Projektordner):  python scripts/measure_optimization.py [anzahl] [ordner]
"""

import email
import sys
from email import policy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from proton_mcp.config import load_settings  # noqa: E402
from proton_mcp.imap_client import MailStore  # noqa: E402
from proton_mcp.textclean import (OPTIMIZE_STEPS, extract_body, is_automated, optimize_text,  # noqa: E402
                                  raw_body, strip_quotes)

CHARS_PER_TOKEN = 3.5  # grobe Faustregel für deutschen Text


def load_env(path: Path) -> dict:
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 150
    folder = sys.argv[2] if len(sys.argv) > 2 else "All Mail"
    store = MailStore(load_settings(load_env(Path(".env"))))

    totals = {"automatisch": [0, 0, 0, 0], "persoenlich": [0, 0, 0, 0]}  # Anzahl, roh, vorher, nachher
    step_stats: dict[str, int] = {}
    limit = store.s.max_body_chars
    sent = [0, 0]  # tatsächlich an Claude gesendet (nach Kürzung auf MAX_BODY_CHARS): bisher, optimiert
    with store.connect() as c:
        c.select_folder(folder, readonly=True)
        uids = sorted(c.search(["ALL"]), reverse=True)[:count]
        for i in range(0, len(uids), 50):
            data = c.fetch(uids[i:i + 50], ["BODY.PEEK[]"])
            for item in data.values():
                msg = email.message_from_bytes(item[b"BODY[]"], policy=policy.default)
                kind = "automatisch" if is_automated(msg) else "persoenlich"
                raw, _subtype = raw_body(msg)
                before = strip_quotes(extract_body(msg))
                after = optimize_text(before, automated=kind == "automatisch", stats=step_stats)
                t = totals[kind]
                t[0] += 1
                t[1] += len(raw)
                t[2] += len(before)
                t[3] += len(after)
                sent[0] += min(len(before), limit)
                sent[1] += min(len(after), limit)

    print(f"Stichprobe: {len(uids)} neueste Mails aus '{folder}'\n")
    print(f"{'Art':<12}{'Mails':>6}{'Roh (HTML)':>13}{'bisher':>11}{'optimiert':>11}{'Ersparnis':>11}")
    for kind, (n, raw, before, after) in totals.items():
        if n:
            saving = 100 * (before - after) / before if before else 0
            print(f"{kind:<12}{n:>6}{raw:>13,}{before:>11,}{after:>11,}{saving:>10.1f}%")
    all_before = sum(t[2] for t in totals.values())
    all_after = sum(t[3] for t in totals.values())
    all_raw = sum(t[1] for t in totals.values())
    print(f"\nGesamt: roh {all_raw:,} -> bisher {all_before:,} -> optimiert {all_after:,} Zeichen "
          f"(≈ {(all_before - all_after) / CHARS_PER_TOKEN:,.0f} Tokens gespart, "
          f"{100 * (all_before - all_after) / max(1, all_before):.1f} % gegenüber bisher)")
    print(f"Tatsächlich gesendet (gekürzt auf {limit:,}): bisher {sent[0]:,} -> optimiert {sent[1]:,} Zeichen "
          f"({100 * (sent[0] - sent[1]) / max(1, sent[0]):.1f} % weniger)")
    print("\nEinsparung pro Schritt (Zeichen):")
    for name, _func, automated_only in OPTIMIZE_STEPS:
        note = " (nur automatische Mails)" if automated_only else ""
        print(f"  {name:<22}{step_stats.get(name, 0):>10,}{note}")


if __name__ == "__main__":
    main()
