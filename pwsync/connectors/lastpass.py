"""LastPass via `lpass` (lastpass-cli).

Login is non-interactive through LPASS_ASKPASS: a tiny helper answers the master
password prompt from the environment and, when a one-time MFA code is supplied
(from the GUI's "Test / trust" button), the MFA prompt. With --trust, LastPass
then skips MFA for this device for a while (typically 30 days).

LastPass nests folders with "\\"; this connector exposes them with "/".
"""
import csv
import io
import os
import stat
import subprocess
from datetime import datetime, timezone

from ..core import Item, SyncError
from .base import Connector, Setting

ASKPASS = """#!/bin/sh
case "$1" in
  *[Cc]ode*|*OTP*|*[Oo]ne-[Tt]ime*|*[Aa]uthenticat*|*[Ff]actor*|*[Yy]ubi*)
    [ -n "$PWSYNC_LPASS_OTP" ] || exit 1
    printf '%s\\n' "$PWSYNC_LPASS_OTP" ;;
  *) printf '%s\\n' "$PWSYNC_LPASS_PASSWORD" ;;
esac
"""
FIELDS = "id,url,username,password,extra,name,grouping,last_modified_gmt"
NOTE_URL = "http://sn"


def _ts(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        try:
            return datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc).timestamp()
        except Exception:
            return 0.0


class LastPassConnector(Connector):
    type = "lastpass"
    label = "LastPass"
    settings = [
        Setting("username", "LastPass email"),
        Setting("master_password", "Master password", secret=True),
    ]
    scope_settings = []

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        home = self.workdir / "lpass"
        home.mkdir(exist_ok=True, mode=0o700)
        askpass = self.workdir / "askpass.sh"
        askpass.write_text(ASKPASS)
        askpass.chmod(stat.S_IRWXU)
        self.env = self._base_env()
        self.env.update(LPASS_HOME=str(home), LPASS_ASKPASS=str(askpass), LPASS_DISABLE_PINENTRY="1",
                        LPASS_AGENT_TIMEOUT="900",
                        PWSYNC_LPASS_PASSWORD=self.cfg.get("master_password", ""))
        self._ids = set()
        self._dirty = False

    def lpass(self, *args, stdin=None):
        return self._run(["lpass", *args], self.env, stdin, what=f"lpass {args[0]}")

    def _logged_in(self):
        return subprocess.run(["lpass", "status", "--quiet"], env=self.env).returncode == 0

    def open(self, mfa_code=""):
        if mfa_code:
            if self._logged_in():
                self.lpass("logout", "--force")
            self.env["PWSYNC_LPASS_OTP"] = mfa_code
        try:
            if not self._logged_in():
                try:
                    self.lpass("login", "--trust", "--force", self.cfg["username"])
                except SyncError as e:
                    raise SyncError(f"{e}. If MFA is required, open the connection in the GUI and "
                                    "use 'Test / trust device' with a current MFA code.")
        finally:
            self.env.pop("PWSYNC_LPASS_OTP", None)

    def close(self):
        if self._dirty:
            self.lpass("sync")       # flush the upload queue before we exit
            self._dirty = False

    def test(self, mfa_code=""):
        self.open(mfa_code)
        n = len(self.list({}))
        return f"Logged in as {self.cfg['username']}; {n} items", {}

    # ---- items
    def _export(self):
        out = self.lpass("export", "--sync=now", f"--fields={FIELDS}")
        return [r for r in csv.DictReader(io.StringIO(out))
                if r.get("url") != "http://group" and r.get("id") not in (None, "", "0")]

    def list(self, scope):
        items = []
        for r in self._export():
            note = r.get("url") == NOTE_URL
            items.append(Item(id=r["id"], type="note" if note else "login", name=r.get("name") or "",
                              folder=(r.get("grouping") or "").replace("\\", "/").strip("/"),
                              username="" if note else r.get("username") or "",
                              password="" if note else r.get("password") or "",
                              url="" if note or r.get("url") == "http://" else r.get("url") or "",
                              notes=r.get("extra") or "", modified=_ts(r.get("last_modified_gmt")), raw=r))
        self._ids = {i.id for i in items}
        return items

    @staticmethod
    def _group(folder):
        return folder.strip("/").replace("/", "\\")

    def _fullname(self, item):
        name = item.name.replace("/", "-")
        g = self._group(item.folder)
        return f"{g}/{name}" if g else name

    def create(self, scope, item):
        url = NOTE_URL if item.type == "note" else (item.url or "http://")
        body = (f"URL: {url}\nUsername: {'' if item.type == 'note' else item.username}\n"
                f"Password: {'' if item.type == 'note' else item.password}\n"
                f"Notes:    # Add notes below this line.\n{item.notes}")
        before = set(self._ids)
        self.lpass("add", "--sync=now", "--non-interactive", self._fullname(item), stdin=body)
        self.lpass("sync")
        self._dirty = False
        group = self._group(item.folder)
        new = [r["id"] for r in self._export()
               if r["id"] not in before and r.get("name") == item.name.replace("/", "-")
               and (r.get("grouping") or "") == group]
        self._ids |= set(new) | before
        return new[0] if len(new) == 1 else None

    def update(self, scope, old, new):
        if old.type != new.type:
            raise SyncError(f"'{old.name}': changing login<->secure note is not supported for LastPass")
        edits = [("name", old.name, new.name.replace("/", "-")), ("notes", old.notes, new.notes)]
        if new.type == "login":
            edits += [("username", old.username, new.username), ("password", old.password, new.password),
                      ("url", old.url, new.url or "http://")]
        for fld, before, after in edits:
            if (before or "") != (after or "") and not (fld == "url" and not before and after == "http://"):
                self.lpass("edit", "--sync=now", "--non-interactive", f"--{fld}", old.id, stdin=after)
        if self._group(old.folder) != self._group(new.folder):
            self.lpass("mv", "--sync=now", old.id, self._group(new.folder))
        self._dirty = True

    def delete(self, scope, item):
        self.lpass("rm", "--sync=now", item.id)
        self._dirty = True

