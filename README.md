# pwsync

A self-hosted Docker service that keeps password vaults in sync, configured from a web GUI.

- **Connectors:** LastPass (via `lastpass-cli`) and Bitwarden or Vaultwarden (via the official `bw` CLI).
  More can be added. A connector is one class that lists, creates, updates and deletes items.
- **Jobs:** each job syncs one source A with one destination B. Every job has these controls:
  - **Direction:** one-way `A → B`, or bi-directional `A ⇄ B`.
  - **Scope per side:** a root folder, plus an organization and collection on the Bitwarden side.
  - **Fields:** which of username, password, URL, notes and folder to sync. Name and type always sync.
    Fields you leave out are never overwritten on the other side.
  - **Item types:** logins and/or secure notes.
  - **Folder filters:** include and exclude lists, relative to the root folder and case-insensitive.
    `Work` matches Work and everything under it. `*` matches within one folder name (`Shared-*`),
    `?` matches one character, and `**` matches any number of levels (`**/Archive`).
  - **Deletes:** not propagated (the default), or propagated. Bitwarden deletes go to its 30-day trash.
  - **Safety limit:** a maximum number of deletes per run. Above it, the run aborts without changing anything.
  - **Conflicts** (bi-directional only): newest change wins, A wins, B wins, or skip and report.
  - **Adopt existing:** pair items that already exist on both sides, matched by type, name and username,
    instead of creating duplicates.
  - **Schedule:** every N minutes, or manual only. Dry run is always available.

## Quick start

```bash
mkdir -p secrets && chmod 700 secrets
python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())" > secrets/secret_key
python3 -c "import secrets;print(secrets.token_urlsafe(18))" > secrets/admin_password
chmod 600 secrets/*
docker compose up -d --build
```

Open http://localhost:8080 and log in with the password in `secrets/admin_password`.

1. **Connections** → add each account. Use **Test** to check it.
   - For Bitwarden, use your personal API key (web vault → Settings → Security → Keys) and your master password.
     The test lists your organizations and collections, with their IDs.
   - For a LastPass account with MFA, enter a current code in **Test / trust device**. The container is then
     trusted as a device, so scheduled runs can log in without a code. LastPass usually expires that trust
     after about 30 days. When runs start failing with an MFA error, do this again.
2. **Jobs** → **New job**. Pick A, B, the direction and the options. Then do a **Dry run** and read the log
   before the first real **Run**.

### Example: personal and work LastPass accounts into one Bitwarden account

| Job | A | Direction | B |
|---|---|---|---|
| Personal | LastPass (personal) | → | Bitwarden personal vault, root `LastPass-Personal` |
| Work | LastPass (work / enterprise) | → or ⇄ | A dedicated Bitwarden organization **Work**, its collection, root `Work` |

If your personal LastPass account is linked to the enterprise account, its items also show up as a
folder inside the enterprise vault. Exclude that folder on the Work job, or those items are copied twice.

Keeping work items in their own organization makes them easy to remove later: disable or delete the
Work job, then delete the organization in Bitwarden. That deletes every item it holds.

## How sync works

Each job has a link table that pairs an A item ID with a B item ID. It also stores a hash of the synced
fields as they were at the last sync.

- **One-way:** B mirrors A. If a B copy drifts from A, it is overwritten. If a B copy is deleted, it is
  recreated. A is never written.
- **Bi-directional:** for each pair, the engine compares each side with the stored hash to see which side
  changed. If only one side changed, that side's change is copied over. If both changed, the conflict
  policy decides. Items that exist on only one side are created on the other.
- **Deletes not propagated:** in bi-directional mode, a deleted item leaves a "tombstone" link behind.
  That stops the surviving copy from being re-created on the side where it was deleted.
- **Scope changes count as deletes:** with delete propagation on, narrowing a filter or root folder makes
  the items that fall outside it look deleted. The max-deletes limit is there to catch that.

## Security

- **Connection secrets** are encrypted at rest with AES-256-GCM. The key comes from `PWSYNC_SECRET_KEY_FILE`,
  which compose supplies as a Docker secret. If no key is supplied, one is generated into `/data`, next to
  the database, and a warning is logged.
- **The GUI** uses a single admin password. Sessions are signed cookies with `SameSite=Strict`, every form
  carries a CSRF token, and a strict CSP blocks inline scripts and framing.
- **Failed logins:** after 5 wrong passwords in 15 minutes, logins from that IP address are blocked for
  15 minutes. Behind a reverse proxy, set `PWSYNC_TRUSTED_PROXIES` to the proxy's address so real client
  IPs are used; otherwise all visitors share the proxy's IP and one attacker can block everyone.
- **Exposure:** compose binds the GUI to `127.0.0.1`. Serve it through your reverse proxy or VPN, with
  `PWSYNC_SECURE_COOKIE=1` once it is on HTTPS. **Do not expose it directly to the internet.** It holds
  master passwords.
- **Container hardening:** the container runs as a non-root user, on a read-only root filesystem, with all
  capabilities dropped.
- **Passwords and processes:** passwords reach the CLIs through stdin and environment variables, never as
  command-line arguments.
- **Enterprise policy:** check with your employer's IT or security team before syncing enterprise
  credentials out of a managed vault. Admins can also block `lpass export` by policy, and exports are logged.

## Limitations

- **LastPass writes** (when LastPass is a destination, or in bi-directional jobs) go through `lpass add`,
  `edit`, `mv` and `rm`. They are covered by tests against a simulated `lpass`, but not yet against a real
  account. Start with a one-way dry run, and watch the first bi-directional runs.
- **Not synced:** attachments, TOTP seeds, passkeys, cards, identities, and custom fields.
  Existing values of these are kept on the Bitwarden side.
- **LastPass naming:** a `/` in a LastPass item name is written as `-`, because `lpass` uses `/` to
  separate folders.
- **Type changes:** changing an item between login and secure note isn't supported on the LastPass side.
- **One run at a time:** jobs run one after another, because the CLIs keep local state.

## Development

```bash
uv venv .venv && uv pip install -r requirements.txt pytest httpx
.venv/bin/python -m pytest -q
```

The tests use fake `lpass` and `bw` binaries in `tests/fakebin`, so they never touch real accounts.
