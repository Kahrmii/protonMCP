"""Zeigt den SHA-256-Fingerabdruck des Bridge-Zertifikats (ohne Login).

Aufruf:  python scripts/bridge_fingerprint.py [host] [port]
Den Wert als BRIDGE_CERT_SHA256 in die .env eintragen.
"""

import hashlib
import ssl
import sys

from imapclient import IMAPClient

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 1143

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

client = IMAPClient(host, port=port, ssl=False, timeout=10)
client.starttls(ctx)
der = client.socket().getpeercert(binary_form=True)
client.logout()
print(hashlib.sha256(der).hexdigest())
