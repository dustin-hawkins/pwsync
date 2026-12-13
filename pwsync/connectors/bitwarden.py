"""Bitwarden / Vaultwarden via the official `bw` CLI."""
import base64
import json
from datetime import datetime

from ..core import Item
from .base import Connector, Setting

BW_TYPES = {1: "login", 2: "note"}


def _ts(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


class BitwardenConnector(Connector):
    type = "bitwarden"
    label = "Bitwarden / Vaultwarden"
    settings = [
        Setting("server", "Server URL", default="https://vault.bitwarden.com",
                help="bitwarden.com, https://vault.bitwarden.eu, or your Vaultwarden URL"),
        Setting("client_id", "API client_id", help="Web vault → Settings → Security → Keys → View API key"),
        Setting("client_secret", "API client_secret", secret=True),
        Setting("master_password", "Master password", secret=True),
    ]
    scope_settings = [
        Setting("org_id", "Organization ID", required=False,
                help="Blank = personal vault. Run 'Test' on the connection to list IDs."),
        Setting("collection_id", "Collection ID", required=False, help="Required when an organization is set"),
    ]

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.env = self._base_env()
        self.env.update(BITWARDENCLI_APPDATA_DIR=str(self.workdir / "bw"),
                        BW_CLIENTID=self.cfg.get("client_id", ""),
                        BW_CLIENTSECRET=self.cfg.get("client_secret", ""),
                        BW_PASSWORD=self.cfg.get("master_password", ""))
        self._folders = None
        self._items = None

    def bw(self, *args, payload=None):
        stdin = base64.b64encode(json.dumps(payload).encode()).decode() if payload is not None else None
        return self._run(["bw", *args, "--nointeraction"], self.env, stdin, what=f"bw {args[0]}")

    def open(self, mfa_code=""):
        status = json.loads(self.bw("status"))
        server = (self.cfg.get("server") or "https://vault.bitwarden.com").rstrip("/")
        if status.get("status") != "unauthenticated" and (status.get("serverUrl") or "").rstrip("/") not in ("", server):
            self.bw("logout")
            status["status"] = "unauthenticated"
        if status.get("status") == "unauthenticated":
            self.bw("config", "server", server)
            self.bw("login", "--apikey")
        self.env["BW_SESSION"] = self.bw("unlock", "--passwordenv", "BW_PASSWORD", "--raw").strip()
        self.bw("sync")
        self._folders = self._items = None

    def close(self):
        if "BW_SESSION" in self.env:
            try:
                self.bw("lock")
            finally:
                self.env.pop("BW_SESSION", None)

    def test(self, mfa_code=""):
        self.open()
        try:
            st = json.loads(self.bw("status"))
            orgs = []
            for o in json.loads(self.bw("list", "organizations")):
                cols = json.loads(self.bw("list", "collections", "--organizationid", o["id"]))
                orgs.append({"id": o["id"], "name": o["name"],
                             "collections": [{"id": c["id"], "name": c["name"]} for c in cols]})
            n = len(json.loads(self.bw("list", "items")))
            return f"Logged in as {st.get('userEmail')}; {n} items visible", {"orgs": orgs}
        finally:
            self.close()

    # ---- folders
    def folders(self):
        if self._folders is None:
            self._folders = {f["id"]: f["name"] for f in json.loads(self.bw("list", "folders")) if f.get("id")}
        return self._folders

    def folder_id(self, name):
        if not name:
            return None
        for fid, fname in self.folders().items():
            if fname == name:
                return fid
        created = json.loads(self.bw("create", "folder", payload={"name": name}))
        self._folders[created["id"]] = name
        return created["id"]

    # ---- items
    def _in_scope(self, raw, scope):
        org = scope.get("org_id") or None
        if raw.get("organizationId") != org:
            return False
        col = scope.get("collection_id")
        return not (org and col and col not in (raw.get("collectionIds") or []))

    def list(self, scope):
        if self._items is None:
            self._items = json.loads(self.bw("list", "items"))
        folders = self.folders()
        out = []
        for raw in self._items:
            t = BW_TYPES.get(raw.get("type"))
            if not t or raw.get("deletedDate") or not self._in_scope(raw, scope):
                continue
            login = raw.get("login") or {}
            uris = login.get("uris") or []
            out.append(Item(id=raw["id"], type=t, name=raw.get("name") or "",
                            folder=folders.get(raw.get("folderId"), ""),
                            username=login.get("username") or "", password=login.get("password") or "",
                            url=(uris[0].get("uri") if uris else "") or "", notes=raw.get("notes") or "",
                            modified=_ts(raw.get("revisionDate") or ""), raw=raw))
        return out

    def _apply(self, raw, item):
        raw.update(type=1 if item.type == "login" else 2, name=item.name,
                   notes=item.notes or None, folderId=self.folder_id(item.folder))
        if item.type == "note":
            raw["login"] = None
            raw["secureNote"] = {"type": 0}
        else:
            login = raw.get("login") or {"totp": None}
            uris = list(login.get("uris") or [])
            if item.url:
                uris = [{**(uris[0] if uris else {"match": None}), "uri": item.url}] + uris[1:]
            else:
                uris = uris[1:]
            login.update(username=item.username or None, password=item.password or None, uris=uris)
            raw["login"] = login
            raw["secureNote"] = None
        return raw

    def create(self, scope, item):
        org = scope.get("org_id") or None
        raw = {"organizationId": org,
               "collectionIds": [scope["collection_id"]] if org and scope.get("collection_id") else None,
               "favorite": False, "reprompt": 0, "fields": [], "card": None, "identity": None}
        created = json.loads(self.bw("create", "item", payload=self._apply(raw, item)))
        return created["id"]

    def update(self, scope, old, new):
        raw = json.loads(json.dumps(old.raw))   # deep copy; keeps fields, history, totp, etc.
        self.bw("edit", "item", old.id, payload=self._apply(raw, new))

    def delete(self, scope, item):
        self.bw("delete", "item", item.id)     # goes to Bitwarden trash (recoverable 30 days)
