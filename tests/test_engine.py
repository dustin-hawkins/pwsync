import itertools

import pytest

from pwsync import engine
from pwsync.core import Item, SyncError

_ids = itertools.count(1000)


class FakeVault:
    def __init__(self, *items):
        self.items = {i.id: i for i in items}
        self.writes = []

    def list(self, scope):
        return [i.copy() for i in self.items.values()]

    def create(self, scope, item):
        nid = str(next(_ids))
        self.items[nid] = item.copy(id=nid)
        self.writes.append(("create", nid))
        return nid

    def update(self, scope, old, new):
        self.items[old.id] = new.copy(id=old.id)
        self.writes.append(("update", old.id))

    def delete(self, scope, item):
        del self.items[item.id]
        self.writes.append(("delete", item.id))


class MemStore:
    def __init__(self):
        self.links, self.n = {}, 0

    def rows(self):
        return [dict(v, id=k) for k, v in self.links.items()]

    def add(self, a_id, b_id, h):
        self.n += 1
        self.links[self.n] = {"a_id": a_id, "b_id": b_id, "hash": h}

    def update(self, link_id, **kw):
        self.links[link_id].update(kw)

    def delete(self, link_id):
        del self.links[link_id]


def login(id, name, pw="pw", folder="", user="me", url="https://x", modified=0):
    return Item(id=id, type="login", name=name, folder=folder, username=user, password=pw, url=url,
                modified=modified)


def sync(a, b, store, bidir=False, a_root="", b_root="", dry=False, **opts):
    log = []
    res = engine.run(engine.Side("A", "a", a, {"root": a_root}), engine.Side("B", "b", b, {"root": b_root}),
                     store.rows(), store, opts, bidir, log.append, dry_run=dry)
    return res.stats, log


def by_name(vault):
    return {i.name: i for i in vault.items.values()}


def test_one_way_create_then_idempotent():
    a, b, s = FakeVault(login("1", "Gmail", folder="Email")), FakeVault(), MemStore()
    st, _ = sync(a, b, s, b_root="LP")
    assert st["created_b"] == 1
    assert by_name(b)["Gmail"].folder == "LP/Email"
    b.writes.clear()
    st, _ = sync(a, b, s, b_root="LP")
    assert b.writes == [] and st["created_b"] == 0


def test_dry_run_writes_nothing():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    st, log = sync(a, b, s, dry=True)
    assert st["created_b"] == 1 and b.items == {} and s.links == {}
    assert any("(dry run)" in line for line in log)


def test_one_way_update_and_dest_drift_is_overwritten():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a, b, s)
    a.items["1"].password = "new"
    sync(a, b, s)
    assert by_name(b)["Gmail"].password == "new"
    bid = by_name(b)["Gmail"].id
    b.items[bid].password = "tampered"
    st, _ = sync(a, b, s)
    assert st["updated_b"] == 1 and b.items[bid].password == "new"


def test_one_way_never_writes_to_a_and_ignores_unlinked_b():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(login("9", "OnlyInB")), MemStore()
    sync(a, b, s)
    assert a.writes == [] and "OnlyInB" in by_name(b)


def test_field_selection_preserves_unsynced_fields():
    a, b, s = FakeVault(login("1", "Gmail", pw="a")), FakeVault(), MemStore()
    sync(a, b, s, fields=["username", "url"])
    assert by_name(b)["Gmail"].password == ""       # not synced on create
    bid = by_name(b)["Gmail"].id
    b.items[bid].password = "kept"
    a.items["1"].password = "changed"
    a.items["1"].url = "https://new"
    sync(a, b, s, fields=["username", "url"])
    assert b.items[bid].password == "kept" and b.items[bid].url == "https://new"


def test_folder_filters_and_types():
    a = FakeVault(login("1", "Work", folder="Work"), login("2", "Bank", folder="Finance/Banks"),
                  login("3", "Tmp", folder="Work/Old"),
                  Item(id="4", type="note", name="Note", folder="Work", notes="n"))
    b, s = FakeVault(), MemStore()
    sync(a, b, s, include_folders=["Work"], exclude_folders=["Work/Old"], types=["login"])
    assert set(by_name(b)) == {"Work"}


def test_root_scopes_items_on_both_sides():
    a = FakeVault(login("1", "In", folder="Personal/x"), login("2", "Out", folder="Other"))
    b, s = FakeVault(), MemStore()
    sync(a, b, s, a_root="Personal", b_root="LP")
    assert {i.folder for i in b.items.values()} == {"LP/x"}


def test_one_way_delete_modes():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a, b, s)
    del a.items["1"]
    st, _ = sync(a, b, s)                            # delete_mode none: B copy left, unlinked
    assert st["deleted_b"] == 0 and len(b.items) == 1 and s.links == {}

    a2, b2, s2 = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a2, b2, s2)
    del a2.items["1"]
    st, _ = sync(a2, b2, s2, delete_mode="propagate")
    assert st["deleted_b"] == 1 and b2.items == {}


def test_one_way_recreates_item_deleted_in_dest():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a, b, s)
    b.items.clear()
    st, _ = sync(a, b, s)
    assert st["created_b"] == 1 and len(s.links) == 1


def test_max_deletes_guard():
    a = FakeVault(*[login(str(i), f"n{i}") for i in range(5)])
    b, s = FakeVault(), MemStore()
    sync(a, b, s)
    a.items.clear()
    with pytest.raises(SyncError):
        sync(a, b, s, delete_mode="propagate", max_deletes=3)
    assert len(b.items) == 5


def test_adopt_pairs_existing_items_instead_of_duplicating():
    a = FakeVault(login("1", "Gmail", pw="a"))
    b = FakeVault(login("x", "gmail", pw="old"))       # same type/name/user (case-insensitive)
    s = MemStore()
    st, _ = sync(a, b, s)
    assert len(b.items) == 1 and b.items["x"].password == "a" and st["linked"] == 1
    a3, b3, s3 = FakeVault(login("1", "Gmail")), FakeVault(login("x", "Gmail")), MemStore()
    st, _ = sync(a3, b3, s3, adopt=False)
    assert len(b3.items) == 2


# ---------------------------------------------------------------- bi-directional

def test_bidir_creates_both_ways_and_propagates_changes_each_way():
    a, b, s = FakeVault(login("1", "A-only")), FakeVault(login("x", "B-only")), MemStore()
    st, _ = sync(a, b, s, bidir=True)
    assert st["created_a"] == 1 and st["created_b"] == 1
    assert set(by_name(a)) == set(by_name(b)) == {"A-only", "B-only"}
    by_name(b)["A-only"].password = "from-b"
    st, _ = sync(a, b, s, bidir=True)
    assert st["updated_a"] == 1 and by_name(a)["A-only"].password == "from-b"
    by_name(a)["B-only"].password = "from-a"
    st, _ = sync(a, b, s, bidir=True)
    assert st["updated_b"] == 1 and by_name(b)["B-only"].password == "from-a"
    a.writes.clear(), b.writes.clear()
    sync(a, b, s, bidir=True)
    assert a.writes == b.writes == []


@pytest.mark.parametrize("policy,expect", [("a_wins", "A"), ("b_wins", "B"), ("newest", "B"), ("skip", None)])
def test_bidir_conflict_policies(policy, expect):
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a, b, s, bidir=True)
    by_name(a)["Gmail"].password, by_name(a)["Gmail"].modified = "A", 100
    by_name(b)["Gmail"].password, by_name(b)["Gmail"].modified = "B", 200
    st, _ = sync(a, b, s, bidir=True, conflict=policy)
    if expect is None:
        assert st["conflicts"] == 1 and by_name(a)["Gmail"].password == "A" and by_name(b)["Gmail"].password == "B"
    else:
        assert by_name(a)["Gmail"].password == by_name(b)["Gmail"].password == expect


def test_bidir_delete_none_keeps_tombstone_and_does_not_resurrect():
    a, b, s = FakeVault(login("1", "Gmail")), FakeVault(), MemStore()
    sync(a, b, s, bidir=True)
    b.items.clear()
    sync(a, b, s, bidir=True)                         # tombstone
    st, _ = sync(a, b, s, bidir=True)
    assert b.items == {} and st["created_b"] == 0 and "1" in a.items


def test_bidir_delete_propagates_both_directions():
    a, b, s = FakeVault(login("1", "One"), login("2", "Two")), FakeVault(), MemStore()
    sync(a, b, s, bidir=True)
    del a.items["1"]
    del b.items[by_name(b)["Two"].id]
    st, _ = sync(a, b, s, bidir=True, delete_mode="propagate")
    assert st["deleted_a"] == 1 and st["deleted_b"] == 1 and a.items == {} and b.items == {}
    assert s.links == {}


def test_failed_write_is_counted_and_run_continues():
    class Flaky(FakeVault):
        def create(self, scope, item):
            if item.name == "bad":
                raise RuntimeError("boom")
            return super().create(scope, item)
    a, b, s = FakeVault(login("1", "bad"), login("2", "good")), Flaky(), MemStore()
    st, _ = sync(a, b, s)
    assert st["errors"] == 1 and "good" in by_name(b) and len(s.links) == 1


# ---------------------------------------------------------------- folder patterns

@pytest.mark.parametrize("folder,pattern,expected", [
    ("Work", "Work", True),
    ("Work/Clients/Acme", "Work", True),             # plain name covers subfolders
    ("Workshop", "Work", False),
    ("Personal/Work", "Work", False),                # anchored at the root
    ("work/clients", "WORK/Clients", True),          # case-insensitive
    ("Shared-Sales", "Shared-*", True),
    ("Shared-Sales/EU", "shared-*", True),
    ("Personal", "Shared-*", False),
    ("Work/Archive", "*/Archive", True),
    ("Archive", "*/Archive", False),                 # * is exactly one level
    ("A/B/C/Old", "**/Old", True),                   # ** is any depth
    ("Old", "**/Old", True),                         # ...including zero levels
    ("Old/x", "**/old", True),
    ("A/Older", "**/Old", False),
    ("Team1", "Team?", True),
    ("Team12", "Team?", False),
    ("Keys [old]", "Keys [old]", True),              # [ ] are literal, not a character class
    ("Keys o", "Keys [old]", False),
    ("", "**", True),
    ("anything/at/all", "**", True),
])
def test_folder_matches(folder, pattern, expected):
    assert engine.folder_matches(folder, pattern) is expected


def test_wildcard_filters_in_a_sync():
    a = FakeVault(login("1", "S1", folder="Shared-Sales"), login("2", "S2", folder="shared-ops/Old"),
                  login("3", "P", folder="Personal"), login("4", "W", folder="work/Archive"))
    b, s = FakeVault(), MemStore()
    sync(a, b, s, include_folders=["Shared-*", "Work"], exclude_folders=["**/old"])
    assert set(by_name(b)) == {"S1", "W"}
