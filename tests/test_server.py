import asyncio

from proton_mcp.config import load_settings
from proton_mcp.server import build_server

EXPECTED = {"ordner_auflisten", "mails_suchen", "mail_lesen", "thread_lesen", "anhaenge_auflisten",
            "als_gelesen_markieren", "label_setzen", "verschieben", "archivieren", "in_papierkorb",
            "entwurf_erstellen", "antworten"}  # Sende-Tools nur mit SEND_ENABLED=true (siehe test_compose.py)


def test_server_builds_and_registers_all_tools():
    server = build_server(load_settings({"BRIDGE_USER": "u", "BRIDGE_PASSWORD": "p", "BRIDGE_CERT_SHA256": "00"}))
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    assert set(tools) == EXPECTED
    assert tools["in_papierkorb"].annotations.destructive_hint is True
    assert tools["mails_suchen"].annotations.read_only_hint is True
    assert tools["archivieren"].input_schema["properties"]["mail_ids"]["maxItems"] == 50
    assert not any("loeschen" in name or "delete" in name for name in tools)
