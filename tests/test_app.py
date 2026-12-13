"""End-to-end: web GUI + runner + real connectors driving fake `lpass`/`bw` binaries."""
import json
import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FAKEBIN = Path(__file__).parent / "fakebin"
ADMIN = "correct horse battery"


@pytest.fixture
def env(tmp_path, monkeypatch):
    seed = tmp_path / "fake_lpass_seed.json"
    seed.write_text(json.dumps({
        "1": {"name": "Gmail", "grouping": "Email", "url": "https://mail.google.com", "username": "me",
              "password": "pw1", "extra": "", "last_modified_gmt": "1700000000"},
        "2": {"name": "WiFi", "grouping": "", "url": "http://sn", "username": "", "password": "",
              "extra": "ssid: home\npass: x", "last_modified_gmt": "1700000000"},
        "3": {"name": "Bank", "grouping": "Finance\\Banks", "url": "https://bank", "username": "me",
              "password": "pw3", "extra": "", "last_modified_gmt": "1700000000"},
        "4": {"name": "Linked", "grouping": "Linked-Personal", "url": "https://x", "username": "me",
              "password": "x", "extra": "", "last_modified_gmt": "1700000000"},
    }))
    monkeypatch.setenv("PATH", f"{FAKEBIN}:{os.environ['PATH']}")
    monkeypatch.setenv("PWSYNC_ADMIN_PASSWORD", ADMIN)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("PWSYNC_SECRET_KEY", raising=False)
    from pwsync.app import create_app
    app = create_app(tmp_path / "data", start_runner=False)
    client = TestClient(app, follow_redirects=False)
    return app, client, tmp_path / "data"


def csrf(client, url="/login"):
    return re.search(r'name="csrf" value="([^"]+)"', client.get(url).text).group(1)


def login(client):
    tok = csrf(client)
    r = client.post("/login", data={"csrf": tok, "password": ADMIN})
    assert r.status_code == 303
    return csrf(client, "/")


def bw_vault(data, conn_id):
    return json.loads((data / "state" / f"conn-{conn_id}" / "bw" / "fake.json").read_text())


def lp_vault(data, conn_id):
    return json.loads((data / "state" / f"conn-{conn_id}" / "lpass" / "vault.json").read_text())["items"]


def add_conn(client, tok, ctype, **fields):
    r = client.post("/connections/save", data={"csrf": tok, "type": ctype, **fields})
    assert r.status_code == 303, r.text
    return int(re.search(r"/connections/(\d+)", r.headers["location"]).group(1))


def save_job(client, tok, **fields):
    data = {"csrf": tok, "name": "job", "enabled": "1", "direction": "a_to_b", "fields": list(
        ("username", "password", "url", "notes", "folder")), "types": ["login", "note"], "delete_mode": "none",
        "conflict": "newest", "adopt": "1", "max_deletes": "25", "interval_min": "0"}
    data.update(fields)
    return client.post("/jobs/save", data=data)


def test_auth_and_csrf(env):
    app, client, _ = env
    assert client.get("/").headers["location"] == "/login"
    tok = csrf(client)
    r = client.post("/login", data={"csrf": tok, "password": "nope"})
    assert "Wrong password" in r.text
    tok = login(client)
    assert client.post("/connections/save", data={"type": "lastpass"}).status_code == 403
    assert client.get("/").status_code == 200
    assert "frame-ancestors 'none'" in client.get("/").headers["content-security-policy"]


def test_login_throttle_and_nonblocking_delay(env):
    import time as _t
    app, client, _ = env
    tok = csrf(client)
    t0 = _t.time()
    for _ in range(5):
        assert "Wrong password" in client.post("/login", data={"csrf": tok, "password": "nope"}).text
    r = client.post("/login", data={"csrf": tok, "password": ADMIN})     # locked out, even with the right password
    assert r.status_code == 429 and "Too many failed attempts" in r.text
    assert _t.time() - t0 < 10


def test_full_flow_one_way_and_bidirectional(env):
    app, client, data = env
    tok = login(client)
    lp = add_conn(client, tok, "lastpass", name="Personal LP", username="me@personal", master_password="lppw")
    bw = add_conn(client, tok, "bitwarden", name="Main BW", server="https://vault.bitwarden.com",
                  client_id="user.x", client_secret="secret", master_password="bwpw")

    # secrets are never rendered back, and are encrypted in the DB
    page = client.get(f"/connections/{bw}").text
    assert "bwpw" not in page and "secret" not in re.sub(r"client_secret|Secret|secret_", "", page)
    assert b"bwpw" not in (data / "pwsync.db").read_bytes()

    client.post(f"/connections/{lp}/test", data={"csrf": tok})
    client.post(f"/connections/{bw}/test", data={"csrf": tok})
    assert "ok: Logged in as me@personal; 4 items" in client.get("/connections").text
    assert "org1" in client.get(f"/connections/{bw}").text          # org/collection ids listed

    # overlapping same-vault scopes are rejected
    r = save_job(client, tok, a_conn=str(bw), b_conn=str(bw), a_root="", b_root="X")
    assert "overlap" in r.text

    # one-way: LastPass -> BW personal vault under LastPass-Personal, skipping the linked folder
    r = save_job(client, tok, name="personal", a_conn=str(lp), b_conn=str(bw), a_root="",
                 b_root="LastPass-Personal", exclude_folders="Linked-Personal")
    jid = int(r.headers["location"].rsplit("/", 1)[1])
    runner = app.state.runner
    runner.run_job(jid, dry_run=True)
    assert bw_vault(data, bw)["items"] == []
    rid = runner.run_job(jid)
    run = app.state.db.run(rid)
    assert run["status"] == "ok", run["log"]
    v = bw_vault(data, bw)
    folders = {f["id"]: f["name"] for f in v["folders"]}
    got = {i["name"]: (folders.get(i["folderId"]), i["type"]) for i in v["items"]}
    assert got == {"Gmail": ("LastPass-Personal/Email", 1), "WiFi": ("LastPass-Personal", 2),
                   "Bank": ("LastPass-Personal/Finance/Banks", 1)}
    assert all(i["organizationId"] is None for i in v["items"])
    rid = runner.run_job(jid)                                        # idempotent
    assert "B: +0 ~0 -0" in app.state.db.run(rid)["summary"]

    # bi-directional work job: second LastPass account <-> BW org collection
    work = add_conn(client, tok, "lastpass", name="Work LP", username="me@work", master_password="lppw")
    r = save_job(client, tok, name="work", a_conn=str(work), b_conn=str(bw), direction="bidirectional",
                 b_root="Work", b_org_id="org1", b_collection_id="col1", include_folders="Email")
    jid2 = int(r.headers["location"].rsplit("/", 1)[1])
    assert runner.run_job(jid2) and app.state.db.runs(1)[0]["status"] == "ok", app.state.db.runs(1)[0]["log"]
    v = bw_vault(data, bw)
    org_items = [i for i in v["items"] if i["organizationId"] == "org1"]
    assert [i["name"] for i in org_items] == ["Gmail"] and org_items[0]["collectionIds"] == ["col1"]

    # change the password in Bitwarden -> flows back to the work LastPass account
    for i in v["items"]:
        if i["organizationId"] == "org1":
            i["login"]["password"] = "changed-in-bw"
            i["revisionDate"] = "2026-06-01T00:00:00.000Z"
    (data / "state" / f"conn-{bw}" / "bw" / "fake.json").write_text(json.dumps(v))
    runner.run_job(jid2)
    assert app.state.db.runs(1)[0]["summary"].startswith("A: +0 ~1"), app.state.db.runs(1)[0]["log"]
    assert lp_vault(data, work)["1"]["password"] == "changed-in-bw"
    # personal LastPass untouched (separate connection / state)
    assert lp_vault(data, lp)["1"]["password"] == "pw1"

    # a new item created in the BW org flows to LastPass, in the right folder
    v = bw_vault(data, bw)
    v["items"].append({"id": "new1", "type": 1, "name": "CRM", "organizationId": "org1", "collectionIds": ["col1"],
                       "folderId": next(f["id"] for f in v["folders"] if f["name"] == "Work/Email"),
                       "login": {"username": "dh", "password": "crm", "uris": [{"uri": "https://crm"}]},
                       "notes": None, "revisionDate": "2026-06-01T00:00:00.000Z"})
    (data / "state" / f"conn-{bw}" / "bw" / "fake.json").write_text(json.dumps(v))
    runner.run_job(jid2)
    assert app.state.db.runs(1)[0]["status"] == "ok", app.state.db.runs(1)[0]["log"]
    crm = [i for i in lp_vault(data, work).values() if i["name"] == "CRM"]
    assert len(crm) == 1 and crm[0]["grouping"] == "Email" and crm[0]["password"] == "crm"
    assert app.state.db.link_count(jid2) == 2                       # new LastPass id was discovered


def test_lastpass_mfa_trust_flow(env, monkeypatch):
    app, client, data = env
    (data.parent / "fake_lpass_mfa").write_text("123456")
    tok = login(client)
    lp = add_conn(client, tok, "lastpass", name="LP", username="me@p", master_password="lppw")
    client.post(f"/connections/{lp}/test", data={"csrf": tok})
    assert "FAILED" in client.get(f"/connections/{lp}").text
    client.post(f"/connections/{lp}/test", data={"csrf": tok, "mfa_code": "123456"})
    assert "ok: Logged in" in client.get(f"/connections/{lp}").text
    # later logins (e.g. scheduled runs) work without a code
    (data / "state" / f"conn-{lp}" / "lpass" / "vault.json").write_text(
        json.dumps({**json.loads((data / "state" / f"conn-{lp}" / "lpass" / "vault.json").read_text()),
                    "logged_in": False}))
    client.post(f"/connections/{lp}/test", data={"csrf": tok})
    assert "ok: Logged in" in client.get(f"/connections/{lp}").text


def test_secret_kept_when_left_blank(env):
    app, client, data = env
    tok = login(client)
    bw = add_conn(client, tok, "bitwarden", name="BW", server="https://vault.bitwarden.com",
                  client_id="u", client_secret="secret", master_password="bwpw")
    add_conn(client, tok, "bitwarden", id=str(bw), name="BW renamed", server="https://vault.bitwarden.com",
             client_id="u", client_secret="", master_password="")
    c = app.state.db.connection(bw, with_secrets=True)
    assert c["name"] == "BW renamed" and c["secrets"] == {"client_secret": "secret", "master_password": "bwpw"}
