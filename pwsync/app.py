"""Web GUI + API surface. Server-rendered; a few lines of JS only for form niceties."""
import asyncio
import hashlib
import hmac
import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import connectors
from .core import ITEM_TYPES, SYNC_FIELDS, SyncError
from .db import DB
from .engine import CONFLICT_POLICIES, DELETE_MODES, DEFAULT_OPTIONS
from .runner import Runner

HERE = Path(__file__).parent
os.umask(0o077)


def _env_or_file(name):
    v = os.environ.get(name)
    f = os.environ.get(name + "_FILE")
    return Path(f).read_text().strip() if not v and f else (v or "")


def create_app(data_dir=None, start_runner=True):
    data_dir = Path(data_dir or os.environ.get("PWSYNC_DATA", "/data"))
    admin_pw = _env_or_file("PWSYNC_ADMIN_PASSWORD")
    if len(admin_pw) < 12:
        raise SystemExit("Set PWSYNC_ADMIN_PASSWORD (or PWSYNC_ADMIN_PASSWORD_FILE), at least 12 characters.")

    db = DB(data_dir)
    runner = Runner(db, data_dir / "state")
    if start_runner:
        runner.start()

    app = FastAPI(title="pwsync", docs_url=None, redoc_url=None, openapi_url=None)
    session_key = hmac.new(db.cipher_key_fingerprint, b"session", hashlib.sha256).hexdigest()
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    tpl = Jinja2Templates(directory=HERE / "templates")
    tpl.env.filters["ts"] = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "—"
    app.state.db, app.state.runner = db, runner

    def page(request, name, status_code=200, **ctx):
        ctx.update(csrf=request.session.get("csrf", ""), path=request.url.path)
        return tpl.TemplateResponse(request, name, ctx, status_code=status_code)

    def go(url):
        return RedirectResponse(url, status_code=303)

    async def form(request):
        f = await request.form()
        if not hmac.compare_digest(f.get("csrf", ""), request.session.get("csrf", "-")):
            raise HTTPException(403, "bad CSRF token; reload the page")
        return f

    @app.middleware("http")
    async def auth(request: Request, call_next):
        p = request.url.path
        if p.startswith("/static/") or p in ("/login", "/healthz") or request.session.get("user"):
            resp = await call_next(request)
        else:
            resp = go("/login")
        resp.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                             "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"})
        return resp

    # ------------------------------------------------------------ auth
    @app.get("/healthz")
    def healthz():
        return PlainTextResponse("ok")

    @app.get("/login")
    def login_page(request: Request):
        request.session.setdefault("csrf", secrets.token_urlsafe(24))
        return page(request, "login.html", error=None)

    failures = {}            # client ip -> recent failed-login timestamps
    MAX_FAILS, WINDOW = 5, 15 * 60

    @app.post("/login")
    async def login(request: Request):
        f = await form(request)
        ip = request.client.host if request.client else "?"
        now = time.time()
        recent = [t for t in failures.get(ip, []) if now - t < WINDOW]
        if len(recent) >= MAX_FAILS:
            failures[ip] = recent
            return page(request, "login.html", error="Too many failed attempts. Try again in 15 minutes.",
                        status_code=429)
        if hmac.compare_digest(f.get("password", "").encode(), admin_pw.encode()):
            failures.pop(ip, None)
            request.session.clear()
            request.session.update(user="admin", csrf=secrets.token_urlsafe(24))
            return go("/")
        recent.append(now)
        failures[ip] = recent
        if len(failures) > 10000:                       # bound memory under spraying
            for k in [k for k, v in failures.items() if now - v[-1] >= WINDOW]:
                failures.pop(k, None)
        await asyncio.sleep(1)                          # non-blocking delay
        return page(request, "login.html", error="Wrong password")

    @app.post("/logout")
    async def logout(request: Request):
        await form(request)
        request.session.clear()
        return go("/login")

    # ------------------------------------------------------------ dashboard
    @app.get("/")
    def dashboard(request: Request):
        conns = {c["id"]: c for c in db.connections()}
        return page(request, "dashboard.html", jobs=db.jobs(), conns=conns, last=db.last_runs(),
                    runs=db.runs(15), busy=runner.busy())

    # ------------------------------------------------------------ connections
    @app.get("/connections")
    def connections_page(request: Request):
        return page(request, "connections.html", conns=db.connections(), types=connectors.CONNECTORS)

    @app.get("/connections/new")
    def connection_new(request: Request, type: str):
        if type not in connectors.CONNECTORS:
            raise HTTPException(404)
        return page(request, "connection_form.html", c=None, ctype=connectors.CONNECTORS[type], msg=None)

    @app.get("/connections/{cid}")
    def connection_edit(request: Request, cid: int, msg: str = ""):
        c = db.connection(cid) or _404()
        return page(request, "connection_form.html", c=c, ctype=connectors.CONNECTORS[c["type"]], msg=msg)

    @app.post("/connections/save")
    async def connection_save(request: Request):
        f = await form(request)
        ctype = connectors.CONNECTORS.get(f.get("type")) or _404()
        cid = int(f["id"]) if f.get("id") else None
        settings = {s.key: f.get(s.key, "").strip() for s in ctype.settings if not s.secret}
        secrets_ = {s.key: f.get(s.key, "") for s in ctype.settings if s.secret}
        cid = db.save_connection(cid, f.get("name", "").strip() or ctype.label, ctype.type, settings, secrets_)
        return go(f"/connections/{cid}?msg=Saved.+Use+Test+to+verify+the+login.")

    @app.post("/connections/{cid}/test")
    async def connection_test(request: Request, cid: int):
        f = await form(request)
        conn = db.connection(cid, with_secrets=True) or _404()

        def do():
            with runner.cli_lock:
                c = connectors.make(conn, runner.workdir, lambda s: None)
                return c.test(f.get("mfa_code", "").strip())
        try:
            msg, meta = await run_in_threadpool(do)
            db.set_connection_status(cid, "ok: " + msg, meta if meta else None)
        except (SyncError, Exception) as e:
            msg = f"FAILED: {e}"
            db.set_connection_status(cid, msg)
        return go(f"/connections/{cid}")

    @app.post("/connections/{cid}/delete")
    async def connection_delete(request: Request, cid: int):
        await form(request)
        try:
            db.delete_connection(cid)
        except ValueError as e:
            return go(f"/connections/{cid}?msg=Cannot+delete:+{e}")
        return go("/connections")

    # ------------------------------------------------------------ jobs
    def job_ctx(request, job, error=None):
        return page(request, "job_form.html", job=job, conns=db.connections(), types=connectors.CONNECTORS,
                    all_fields=SYNC_FIELDS, all_types=ITEM_TYPES, conflicts=CONFLICT_POLICIES,
                    delete_modes=DELETE_MODES, error=error,
                    links=db.link_count(job["id"]) if job.get("id") else 0,
                    runs=db.runs(10, job["id"]) if job.get("id") else [])

    @app.get("/jobs/new")
    def job_new(request: Request):
        return job_ctx(request, {"name": "", "enabled": 1, "a_conn": None, "b_conn": None, "a_scope": {},
                                 "b_scope": {}, "direction": "a_to_b", "options": dict(DEFAULT_OPTIONS),
                                 "interval_min": 360})

    @app.get("/jobs/{jid}")
    def job_edit(request: Request, jid: int):
        return job_ctx(request, db.job(jid) or _404())

    @app.post("/jobs/save")
    async def job_save(request: Request):
        f = await form(request)
        lines = lambda k: [x.strip() for x in f.get(k, "").splitlines() if x.strip()]
        scope = lambda s: {k: f.get(f"{s}_{k}", "").strip() for k in ("root", "org_id", "collection_id")}
        job = {
            "id": int(f["id"]) if f.get("id") else None,
            "name": f.get("name", "").strip() or "Untitled job",
            "enabled": 1 if f.get("enabled") else 0,
            "a_conn": int(f.get("a_conn") or 0), "b_conn": int(f.get("b_conn") or 0),
            "a_scope": scope("a"), "b_scope": scope("b"),
            "direction": f.get("direction"),
            "interval_min": max(0, int(f.get("interval_min") or 0)),
            "options": {
                "fields": [x for x in f.getlist("fields") if x in SYNC_FIELDS],
                "types": [x for x in f.getlist("types") if x in ITEM_TYPES],
                "include_folders": lines("include_folders"), "exclude_folders": lines("exclude_folders"),
                "delete_mode": f.get("delete_mode"), "conflict": f.get("conflict"),
                "adopt": bool(f.get("adopt")), "max_deletes": max(0, int(f.get("max_deletes") or 0)),
            },
        }
        err = validate_job(job)
        if err:
            return job_ctx(request, job, err)
        jid = db.save_job(job.pop("id"), **job)
        return go(f"/jobs/{jid}")

    def validate_job(job):
        o = job["options"]
        if not db.connection(job["a_conn"]) or not db.connection(job["b_conn"]):
            return "Pick a connection for both A and B."
        if job["direction"] not in ("a_to_b", "bidirectional"):
            return "Pick a direction."
        if o["delete_mode"] not in DELETE_MODES or o["conflict"] not in CONFLICT_POLICIES:
            return "Invalid delete mode or conflict policy."
        if not o["types"]:
            return "Select at least one item type."
        if job["a_conn"] == job["b_conn"] and job["a_scope"] == job["b_scope"]:
            return "A and B are the same connection with the same scope."
        for s in ("a", "b"):
            conn = db.connection(job[f"{s}_conn"])
            sc = job[f"{s}_scope"]
            if conn["type"] != "bitwarden":
                sc["org_id"] = sc["collection_id"] = ""
            elif sc["org_id"] and not sc["collection_id"]:
                return f"Side {s.upper()}: an organization needs a collection."
        if job["a_conn"] == job["b_conn"] and job["a_scope"]["org_id"] == job["b_scope"]["org_id"]:
            ra, rb = job["a_scope"]["root"].strip("/"), job["b_scope"]["root"].strip("/")
            if not ra or not rb or ra.startswith(rb + "/") or rb.startswith(ra + "/") or ra == rb:
                return "A and B overlap in the same vault; give them separate, non-nested root folders."
        return None

    @app.post("/jobs/{jid}/run")
    async def job_run(request: Request, jid: int):
        f = await form(request)
        db.job(jid) or _404()
        runner.enqueue(jid, dry_run=f.get("dry") == "1")
        return go(urlparse(request.headers.get("referer") or "").path or "/")

    @app.post("/jobs/{jid}/reset")
    async def job_reset(request: Request, jid: int):
        await form(request)
        db.reset_links(jid)
        return go(f"/jobs/{jid}")

    @app.post("/jobs/{jid}/delete")
    async def job_delete(request: Request, jid: int):
        await form(request)
        db.delete_job(jid)
        return go("/")

    # ------------------------------------------------------------ runs
    @app.get("/runs/{rid}")
    def run_page(request: Request, rid: int):
        return page(request, "run.html", run=db.run(rid) or _404())

    # added last = outermost, so request.session exists inside the auth middleware
    app.add_middleware(SessionMiddleware, secret_key=session_key, same_site="strict",
                       https_only=os.environ.get("PWSYNC_SECURE_COOKIE", "0") == "1",
                       max_age=12 * 3600, session_cookie="pwsync")
    return app


def _404():
    raise HTTPException(404)
