"""Connector registry. Each connector describes its own settings so the GUI can render forms."""
from .bitwarden import BitwardenConnector
from .lastpass import LastPassConnector

CONNECTORS = {c.type: c for c in (LastPassConnector, BitwardenConnector)}


def make(conn, workdir, log):
    """conn: dict with id, type, settings, secrets."""
    cls = CONNECTORS[conn["type"]]
    return cls(conn["id"], conn["settings"], conn["secrets"], workdir, log)
