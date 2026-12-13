"""Vault-neutral item model shared by connectors and the sync engine."""
from dataclasses import dataclass, field, replace
from typing import Any

SYNC_FIELDS = ("username", "password", "url", "notes", "folder")
ITEM_TYPES = ("login", "note")


class SyncError(Exception):
    pass


@dataclass
class Item:
    id: str
    type: str                 # "login" | "note"
    name: str
    folder: str = ""          # "/"-separated path; absolute in connectors, root-relative in the engine
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    modified: float = 0.0     # epoch seconds, 0 if unknown
    raw: Any = field(default=None, repr=False, compare=False)

    def copy(self, **kw):
        return replace(self, **kw)


def join_folder(*parts):
    return "/".join(p.strip("/") for p in parts if p and p.strip("/"))


def under_root(folder, root):
    """Return folder relative to root, or None when it lies outside root."""
    root = root.strip("/")
    if not root:
        return folder.strip("/")
    folder = folder.strip("/")
    if folder == root:
        return ""
    if folder.startswith(root + "/"):
        return folder[len(root) + 1:]
    return None
