"""SHA-256-Fingerabdruck des Bridge-Zertifikats – aus der von der Bridge EXPORTIERTEN Datei.

Warum aus der Datei? Würde man den Wert einfach von der laufenden Verbindung übernehmen, vertraute man
jedem Zertifikat, das gerade antwortet – das Pinning wäre wertlos. Maßgeblich ist daher die Datei, die die
Bridge selbst exportiert (Bridge → Einstellungen → Erweitert → TLS-Zertifikate exportieren). Die laufende
Verbindung wird nur zum ABGLEICH herangezogen; weichen beide ab, bricht das Skript ab.

Aufruf:  python scripts/bridge_fingerprint.py <pfad/zur/cert.pem> [host] [port]
Danach den ausgegebenen Wert als BRIDGE_CERT_SHA256 in die .env eintragen.
Die beim Export mit erzeugte key.pem (privater Schlüssel) wird nicht gebraucht – bitte löschen.
"""

import hashlib
import ssl
import sys
from pathlib import Path

from imapclient import IMAPClient


def fingerprint_from_file(path: Path) -> str:
    pem = path.read_text(encoding="ascii")
    if "PRIVATE KEY" in pem:
        sys.exit(f"{path} enthält einen privaten Schlüssel – bitte die cert.pem angeben, nicht die key.pem.")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def fingerprint_from_bridge(host: str, port: int) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    client = IMAPClient(host, port=port, ssl=False, timeout=10)
    client.starttls(ctx)
    der = client.socket().getpeercert(binary_form=True)
    client.logout()
    return hashlib.sha256(der).hexdigest()


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    cert_file = Path(sys.argv[1])
    host = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 1143

    from_file = fingerprint_from_file(cert_file)
    live = fingerprint_from_bridge(host, port)
    print(f"Aus der Exportdatei:          {from_file}")
    print(f"Laufende Bridge (Abgleich):   {live}")
    if from_file != live:
        sys.exit("ABBRUCH: Die laufende Bridge zeigt ein anderes Zertifikat als die Exportdatei. "
                 "Nichts eintragen – erst klären, woher das abweichende Zertifikat kommt.")
    print(f"\nÜbereinstimmung. In die .env eintragen:\nBRIDGE_CERT_SHA256={from_file}")


if __name__ == "__main__":
    main()
