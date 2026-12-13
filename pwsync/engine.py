"""Sync engine.

A job binds side A and side B (connector + scope). The link table remembers which
A item corresponds to which B item, plus a hash of the content as last synced.
Comparing each side's current hash with the stored one tells us *which* side
changed, which is what makes bi-directional sync and conflict detection possible.

Tombstone links (one id empty) remember that a pair was deliberately broken by a
delete that was not propagated, so the survivor is not copied back.
"""
import hashlib
import json
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from .core import ITEM_TYPES, SYNC_FIELDS, Item, SyncError, join_folder, under_root

DEFAULT_OPTIONS = {
    "fields": list(SYNC_FIELDS),        # synced in addition to type + name
    "types": list(ITEM_TYPES),
    "include_folders": [],               # root-relative patterns (see folder_matches); empty = everything
    "exclude_folders": [],
    "delete_mode": "none",               # none | propagate
    "conflict": "newest",                # newest | a_wins | b_wins | skip  (bi-directional only)
    "adopt": True,                       # pair pre-existing items with same type+name+username
    "max_deletes": 25,                   # abort the run if it would delete more than this
}

CONFLICT_POLICIES = ("newest", "a_wins", "b_wins", "skip")
DELETE_MODES = ("none", "propagate")


def merge_options(opts):
    out = dict(DEFAULT_OPTIONS)
    out.update({k: v for k, v in (opts or {}).items() if v is not None})
    out["fields"] = [f for f in out["fields"] if f in SYNC_FIELDS]
    out["types"] = [t for t in out["types"] if t in ITEM_TYPES]
    return out


@dataclass
class Side:
    label: str            # "A" or "B"
    name: str             # connection name, for logs
    connector: object
    scope: dict           # root, org_id, collection_id

    @property
    def root(self):
        return (self.scope.get("root") or "").strip("/")


@dataclass
class Result:
    stats: dict = field(default_factory=lambda: {
        "created_a": 0, "created_b": 0, "updated_a": 0, "updated_b": 0,
        "deleted_a": 0, "deleted_b": 0, "linked": 0, "conflicts": 0, "errors": 0})

    def summary(self):
        s = self.stats
        return (f"A: +{s['created_a']} ~{s['updated_a']} -{s['deleted_a']} | "
                f"B: +{s['created_b']} ~{s['updated_b']} -{s['deleted_b']} | "
                f"linked {s['linked']}, conflicts {s['conflicts']}, errors {s['errors']}")


def _segments_match(pat, segs):
    """True if pattern segments match a leading run of folder segments (so subfolders match too)."""
    if not pat:
        return True
    if pat[0] == "**":
        return any(_segments_match(pat[1:], segs[i:]) for i in range(len(segs) + 1))
    return bool(segs) and fnmatchcase(segs[0], pat[0]) and _segments_match(pat[1:], segs[1:])


def folder_matches(folder, pattern):
    """Case-insensitive folder filter.

    `Work` matches Work and everything below it. `*` and `?` match within one folder
    name, `**` matches any number of folder levels. Other characters are literal.
    """
    segs = [x for x in folder.lower().split("/") if x]
    pat = [x.replace("[", "[[]") for x in pattern.lower().split("/") if x]
    return _segments_match(pat, segs)


def _any_match(folder, patterns):
    return any(folder_matches(folder, p) for p in patterns)


def _clean_patterns(patterns):
    return [p.strip().strip("/") for p in patterns if p and p.strip().strip("/")]


def load_side(side, opts):
    inc = _clean_patterns(opts["include_folders"])
    exc = _clean_patterns(opts["exclude_folders"])
    out = {}
    for it in side.connector.list(side.scope):
        rel = under_root(it.folder, side.root)
        if rel is None or it.type not in opts["types"]:
            continue
        if inc and not _any_match(rel, inc):
            continue
        if exc and _any_match(rel, exc):
            continue
        out[it.id] = it.copy(folder=rel)
    return out


def _norm(s):
    return (s or "").replace("\r\n", "\n").rstrip()


def project(item, fields):
    p = {"type": item.type, "name": _norm(item.name)}
    for f in fields:
        val = _norm(getattr(item, f))
        if item.type == "note" and f in ("username", "password", "url"):
            val = ""
        p[f] = val
    return p


def digest(proj):
    return hashlib.sha256(json.dumps(proj, sort_keys=True).encode()).hexdigest()


def match_key(item):
    return (item.type, _norm(item.name).lower(), _norm(item.username).lower())


def resolve(ai, bi, policy):
    """Winner of a conflict: 'A', 'B' or None (skip)."""
    if policy == "a_wins":
        return "A"
    if policy == "b_wins":
        return "B"
    if policy == "skip":
        return None
    return "B" if (bi.modified or 0) > (ai.modified or 0) else "A"


def build_target(existing, src, fields):
    """Root-relative item to write: existing target (or blank) with synced fields from src."""
    base = existing or Item(id="", type=src.type, name=src.name)
    out = base.copy(type=src.type, name=src.name)
    for f in fields:
        setattr(out, f, getattr(src, f))
    return out


class NullStore:
    def add(self, a_id, b_id, h): pass
    def update(self, link_id, **kw): pass
    def delete(self, link_id): pass


def run(a, b, links, store, opts, bidirectional, log, dry_run=False):
    """Sync side a and side b. links: list of dicts {id, a_id, b_id, hash}."""
    opts = merge_options(opts)
    fields = opts["fields"]
    res = Result()
    if dry_run:
        store = NullStore()

    A = load_side(a, opts)
    B = load_side(b, opts)
    log(f"A '{a.name}' root='{a.root}': {len(A)} items in scope; "
        f"B '{b.name}' root='{b.root}': {len(B)} items in scope; {len(links)} links")

    def P(it):
        return project(it, fields)

    plan = []
    linked_a, linked_b = set(), set()
    for ln in links:
        ai = A.get(ln["a_id"]) if ln["a_id"] else None
        bi = B.get(ln["b_id"]) if ln["b_id"] else None
        if ln["a_id"]:
            linked_a.add(ln["a_id"])
        if ln["b_id"]:
            linked_b.add(ln["b_id"])

        if not ln["a_id"] or not ln["b_id"]:          # tombstone
            if ai is None and bi is None:
                plan.append(("unlink", ln))
            continue

        if ai and bi:
            pa, pb = P(ai), P(bi)
            if pa == pb:
                if digest(pa) != ln["hash"]:
                    plan.append(("rehash", ln, digest(pa)))
                continue
            if not bidirectional:
                plan.append(("update", b, bi, ai, ln))
                continue
            ca, cb = digest(pa) != ln["hash"], digest(pb) != ln["hash"]
            if ca and not cb:
                winner = "A"
            elif cb and not ca:
                winner = "B"
            else:
                winner = resolve(ai, bi, opts["conflict"])
            if winner == "A":
                plan.append(("update", b, bi, ai, ln))
            elif winner == "B":
                plan.append(("update", a, ai, bi, ln))
            else:
                plan.append(("conflict", ai, bi))
        elif ai:                                        # gone from B
            if not bidirectional:
                plan.append(("create", b, ai, ln))      # B mirrors A: put it back
            elif opts["delete_mode"] == "propagate":
                plan.append(("delete", a, ai, ln))
            else:
                plan.append(("tombstone", ln, "b_id"))
        elif bi:                                        # gone from A
            if opts["delete_mode"] == "propagate":
                plan.append(("delete", b, bi, ln))
            elif bidirectional:
                plan.append(("tombstone", ln, "a_id"))
            else:
                plan.append(("unlink", ln))             # leave B copy, stop managing it
        else:
            plan.append(("unlink", ln))

    free_b = {k: v for k, v in B.items() if k not in linked_b}
    index = {}
    if opts["adopt"]:
        for it in free_b.values():
            index.setdefault(match_key(it), []).append(it)
    for ai in (v for k, v in A.items() if k not in linked_a):
        cands = index.get(match_key(ai))
        bi = cands.pop(0) if cands else None
        if bi is None:
            plan.append(("create", b, ai, None))
            continue
        free_b.pop(bi.id)
        pa, pb = P(ai), P(bi)
        if pa == pb:
            plan.append(("adopt", ai, bi, digest(pa)))
            continue
        winner = resolve(ai, bi, opts["conflict"]) if bidirectional else "A"
        if winner == "A":
            plan.append(("adopt_update", b, bi, ai))
        elif winner == "B":
            plan.append(("adopt_update", a, ai, bi))
        else:
            plan.append(("conflict", ai, bi))
    if bidirectional:
        for bi in free_b.values():
            plan.append(("create", a, bi, None))

    deletes = sum(1 for s in plan if s[0] == "delete")
    if deletes > int(opts["max_deletes"]):
        raise SyncError(f"run would delete {deletes} items (limit {opts['max_deletes']}); "
                        "nothing was changed. Raise max_deletes on the job if this is intended.")

    tag = " (dry run)" if dry_run else ""
    for step in plan:
        kind = step[0]
        try:
            if kind == "create":
                _, tgt, src, ln = step
                item = build_target(None, src, fields)
                new_id = None if dry_run else tgt.connector.create(
                    tgt.scope, item.copy(folder=join_folder(tgt.root, item.folder)))
                res.stats[f"created_{tgt.label.lower()}"] += 1
                log(f"{tgt.label} + {src.name}{tag}")
                if dry_run:
                    continue
                if not new_id:
                    log(f"  ! new id for '{src.name}' unknown; it will be paired on the next run")
                    continue
                a_id, b_id = (src.id, new_id) if tgt is b else (new_id, src.id)
                h = digest(P(src))
                if ln:
                    store.update(ln["id"], a_id=a_id, b_id=b_id, hash=h)
                else:
                    store.add(a_id, b_id, h)
            elif kind in ("update", "adopt_update"):
                if kind == "update":
                    _, tgt, existing, src, ln = step
                else:
                    (_, tgt, existing, src), ln = step, None
                item = build_target(existing, src, fields)
                if not dry_run:
                    tgt.connector.update(tgt.scope, existing.copy(folder=join_folder(tgt.root, existing.folder)),
                                         item.copy(folder=join_folder(tgt.root, item.folder)))
                res.stats[f"updated_{tgt.label.lower()}"] += 1
                log(f"{tgt.label} ~ {src.name}{tag}")
                h = digest(P(src))
                if ln:
                    store.update(ln["id"], hash=h)
                else:
                    a_id, b_id = (src.id, existing.id) if tgt is b else (existing.id, src.id)
                    store.add(a_id, b_id, h)
                    res.stats["linked"] += 1
            elif kind == "delete":
                _, tgt, item, ln = step
                if not dry_run:
                    tgt.connector.delete(tgt.scope, item)
                res.stats[f"deleted_{tgt.label.lower()}"] += 1
                log(f"{tgt.label} - {item.name}{tag}")
                store.delete(ln["id"])
            elif kind == "adopt":
                _, ai, bi, h = step
                store.add(ai.id, bi.id, h)
                res.stats["linked"] += 1
                log(f"= paired existing '{ai.name}'{tag}")
            elif kind == "conflict":
                _, ai, bi = step
                res.stats["conflicts"] += 1
                log(f"! conflict on '{ai.name}': changed on both sides, skipped (policy=skip)")
            elif kind == "rehash":
                store.update(step[1]["id"], hash=step[2])
            elif kind == "tombstone":
                _, ln, gone = step
                store.update(ln["id"], **{gone: None})
                log(f"  deletion of a linked item on {'A' if gone == 'a_id' else 'B'} kept local (delete_mode=none)")
            elif kind == "unlink":
                store.delete(step[1]["id"])
        except Exception as e:  # one bad item must not stop the run
            res.stats["errors"] += 1
            log(f"ERROR {kind}: {e}")
    log(res.summary())
    return res
