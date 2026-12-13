"""Single worker thread (vault CLIs keep local state, so runs never overlap) + scheduler."""
import queue
import threading
import time
import traceback

from . import connectors, engine
from .core import SyncError
from .db import LinkStore


class Runner:
    def __init__(self, db, workdir):
        self.db, self.workdir = db, workdir
        self.q = queue.Queue()
        self.pending = set()
        self.lock = threading.Lock()
        self.cli_lock = threading.Lock()   # guards CLI state dirs (runs + connection tests)
        self.stop = threading.Event()

    def start(self):
        threading.Thread(target=self._worker, daemon=True, name="pwsync-worker").start()
        threading.Thread(target=self._scheduler, daemon=True, name="pwsync-scheduler").start()

    def enqueue(self, job_id, dry_run=False):
        key = (job_id, dry_run)
        with self.lock:
            if key in self.pending:
                return False
            self.pending.add(key)
        self.q.put(key)
        return True

    def busy(self):
        with self.lock:
            return set(self.pending)

    def _scheduler(self):
        while not self.stop.wait(30):
            now = time.time()
            for job in self.db.jobs():
                if job["enabled"] and job["interval_min"] > 0 and \
                        now - (job["last_run"] or 0) >= job["interval_min"] * 60:
                    self.enqueue(job["id"])

    def _worker(self):
        while not self.stop.is_set():
            job_id, dry = self.q.get()
            try:
                with self.cli_lock:
                    self.run_job(job_id, dry)
            finally:
                with self.lock:
                    self.pending.discard((job_id, dry))

    def run_job(self, job_id, dry_run=False):
        job = self.db.job(job_id)
        if not job:
            return
        rid = self.db.start_run(job_id, dry_run)
        if not dry_run:
            self.db.q("UPDATE jobs SET last_run=? WHERE id=?", time.time(), job_id)

        def log(line):
            self.db.append_log(rid, time.strftime("%H:%M:%S ") + line)

        opened = []
        try:
            cache = {}
            sides = []
            for label, cid, scope in (("A", job["a_conn"], job["a_scope"]), ("B", job["b_conn"], job["b_scope"])):
                conn = self.db.connection(cid, with_secrets=True)
                if cid not in cache:
                    c = connectors.make(conn, self.workdir, log)
                    log(f"opening {label}: {conn['name']} ({conn['type']})")
                    c.open()
                    opened.append(c)
                    cache[cid] = c
                sides.append(engine.Side(label, conn["name"], cache[cid], scope))
            res = engine.run(sides[0], sides[1], LinkStore(self.db, job_id).rows(), LinkStore(self.db, job_id),
                             job["options"], job["direction"] == "bidirectional", log, dry_run)
            status = "error" if res.stats["errors"] else "ok"
            self.db.finish_run(rid, status, res.summary())
        except SyncError as e:
            log(f"FAILED: {e}")
            self.db.finish_run(rid, "failed", str(e))
        except Exception as e:
            log("FAILED: " + "".join(traceback.format_exception_only(e)).strip())
            self.db.finish_run(rid, "failed", str(e))
        finally:
            for c in opened:
                try:
                    c.close()
                except Exception as e:
                    log(f"close failed: {e}")
        return rid
