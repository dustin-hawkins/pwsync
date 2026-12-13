import os
import subprocess
from pathlib import Path

from ..core import SyncError


class Setting:
    def __init__(self, key, label, secret=False, required=True, default="", help=""):
        self.key, self.label, self.secret = key, label, secret
        self.required, self.default, self.help = required, default, help


class Connector:
    type = ""
    label = ""
    settings = []          # list[Setting]
    scope_settings = []    # per-job-side settings beyond "root" (e.g. org/collection)

    def __init__(self, conn_id, settings, secrets, workdir, log):
        self.conn_id = conn_id
        self.cfg = {**settings, **secrets}
        self.workdir = Path(workdir) / f"conn-{conn_id}"
        self.workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.log = log

    # lifecycle
    def open(self, mfa_code=""):
        pass

    def close(self):
        pass

    def test(self, mfa_code=""):
        """Log in and return (message, meta dict). meta is stored and shown in the GUI."""
        raise NotImplementedError

    # items; folders on Items are absolute "/"-separated paths
    def list(self, scope):
        raise NotImplementedError

    def create(self, scope, item):
        """Create item; return its new id (or None if it cannot be determined)."""
        raise NotImplementedError

    def update(self, scope, old, new):
        raise NotImplementedError

    def delete(self, scope, item):
        raise NotImplementedError

    # helpers
    def _run(self, cmd, env, stdin=None, what=None):
        r = subprocess.run(cmd, env=env, input=stdin, text=True, capture_output=True, timeout=300)
        if r.returncode != 0:
            msg = (r.stderr or r.stdout).strip().splitlines()
            raise SyncError(f"{what or cmd[0] + ' ' + cmd[1]} failed: {msg[-1] if msg else 'exit ' + str(r.returncode)}")
        return r.stdout

    def _base_env(self):
        keep = ("PATH", "LANG", "LC_ALL", "TZ", "HOME", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS")
        return {k: os.environ[k] for k in keep if k in os.environ}
