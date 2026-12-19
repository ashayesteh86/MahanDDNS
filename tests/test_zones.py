"""A user limited to one domain must not see or touch another one, by page, by API or by a forged form."""
import json
import sqlite3
import pytest
from tests.test_app import csrf, _fake_chain
from tests.test_roles import put_user, sign_in
from app import acme_le, cloudflare as cf, db, sync

ZONES = [{"id": "za", "name": "Mine.test", "name_servers": []}, {"id": "zb", "name": "secret.test", "name_servers": []},
         {"id": "zc", "name": "sub.mine.test", "name_servers": []}]


@pytest.fixture
def world(monkeypatch):
    calls = []
    note = lambda name, ret: (lambda *a, **k: (calls.append((name, *a[1:])), ret)[1])
    rec = {"id": "rec1", "name": "x", "type": "TXT", "content": "v", "modified_on": "t", "ttl": 1}
    monkeypatch.setattr(cf, "list_zones", lambda t: [dict(z) for z in ZONES])
    monkeypatch.setattr(cf, "list_records", note("list", []))
    monkeypatch.setattr(cf, "get_record", note("get", rec))
    for f in ("create_raw", "patch_raw"):
        monkeypatch.setattr(cf, f, note(f, rec))
    monkeypatch.setattr(cf, "delete_record", note("delete", None))
    monkeypatch.setattr(sync, "sync_record", lambda r, *a: (calls.append(("sync", r["name"])), ("unchanged", None))[1])
    started = []
    monkeypatch.setattr(acme_le, "start", lambda cid, by: started.append(cid))
    ids = {}
    with db.conn() as c:
        c.execute("DELETE FROM records"); c.execute("DELETE FROM certificates"); c.execute("DELETE FROM events")
        c.execute("INSERT OR IGNORE INTO accounts(id,name,token_enc,created_at) VALUES (1,'acc',?,'t')", (db.encrypt("t"),))
        for zid, zone, name in (("za", "Mine.test", "www.mine.test"), ("zb", "secret.test", "www.secret.test"), ("zc", "sub.mine.test", "www.sub.mine.test")):
            ids[name] = c.execute("INSERT INTO records(account_id,zone_id,zone_name,name,type,created_at,status,last_error) VALUES (1,?,?,?,'A','t','error','e')",
                                  (zid, zone, name)).lastrowid
        for names, zones in ((["mine.test"], "mine.test"), (["secret.test"], "secret.test"), (["mine.test", "both.secret.test"], "mine.test secret.test"),
                             (["x.sub.mine.test"], "sub.mine.test"), (["unknown.mine.test"], None)):
            full, key = _fake_chain(names)
            ids[names[-1]] = c.execute("INSERT INTO certificates(account_id,domains,status,cert_pem,key_enc,created_at,zones) VALUES (1,?,'ok',?,?,'t',?)",
                                       (json.dumps(names), full, db.encrypt(key), zones)).lastrowid
    for zone in ("Mine.test", "secret.test", "sub.mine.test"):
        db.add_event("updated", f"ev.{zone.lower()} (A)", "1.1.1.1", "2.2.2.2", zone=zone)
    db.add_event("cert_error", "mine.test, both.secret.test", zone="mine.test secret.test")
    db.add_event("user", "someone-secret")
    db.add_event("ip_change", "IPv4", "1.1.1.1", "2.2.2.2")
    put_user("lim", "operator")
    with db.conn() as c:
        c.execute("UPDATE users SET zones='mine.test' WHERE username='lim'")
    u = sign_in("lim")
    u.follow_redirects = True
    return u, ids, calls, started


def test_pages(world):
    u, ids, calls, _ = world
    for p in ("/", "/records", "/certs", "/history", "/dns", "/history?kind=cert_error", "/history?kind=user"):
        t = u.get(p).text
        assert "secret" not in t and "sub.mine.test" not in t and "unknown.mine.test" not in t, p
    assert "www.mine.test" in u.get("/records").text and "ev.mine.test" in u.get("/history").text
    assert "1.1.1.1" in u.get("/history?kind=ip_change").text
    assert [z["name"] for z in u.get("/api/zones?account=1").json()["zones"]] == ["Mine.test"]


def test_records_and_dns(world):
    u, ids, calls, _ = world
    t = csrf(u); h = {"X-CSRF-Token": t}
    assert u.get("/api/records?account=1&zone_id=za").status_code == 200
    for z in ("zb", "zc", "nope", "za/../zb"):
        calls.clear()
        b = {"account": 1, "zone_id": z, "type": "TXT", "name": "x", "content": "v", "modified_on": "t"}
        assert u.get("/api/records", params={"account": 1, "zone_id": z}).status_code == 403
        assert u.post("/api/dns", json=b, headers=h).status_code == 400
        assert u.post("/api/dns/rec1", json=b, headers=h).status_code == 400
        assert u.post("/api/dns/rec1/delete", json=b, headers=h).status_code == 400
        # a forged zone name does not help: the id decides
        u.post("/records", data={"account_id": 1, "zone": z + "|mine.test", "name": "a", "type_a": "1", "csrf_token": t})
        u.post("/records/import", data={"account_id": 1, "zone": z + "|mine.test", "pick": "r9|A|a.mine.test|0|1", "csrf_token": t})
        assert not calls, calls
    b = {"account": 1, "zone_id": "za", "type": "TXT", "name": "www.secret.test", "content": "v", "modified_on": "t"}
    assert u.post("/api/dns", json=b, headers=h).status_code == 200
    assert calls[-1][2]["name"] == "www.secret.test.Mine.test"  # a foreign name ends up inside the own zone
    assert u.post("/api/dns/rec1/delete", json=b, headers=h).status_code == 200
    assert u.post("/api/dns/%2e%2e", json=b, headers=h).status_code == 404
    with db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 3
    for n in ("www.secret.test", "www.sub.mine.test"):
        assert u.post(f"/records/{ids[n]}/toggle", data={"field": "enabled", "csrf_token": t}).status_code == 404
        assert u.post(f"/records/{ids[n]}/delete", data={"csrf_token": t}).status_code == 404
    calls.clear()
    u.post("/sync", data={"csrf_token": t, "record_id": ids["www.secret.test"]})
    assert not calls
    u.post("/sync", data={"csrf_token": t})
    assert calls == [("sync", "www.mine.test")]
    assert u.post(f"/records/{ids['www.mine.test']}/delete", data={"csrf_token": t}).status_code == 200


def test_certificates(world):
    u, ids, calls, started = world
    t = csrf(u); db.set_settings({"acme_email": "boss@private.test"})
    for n in ("secret.test", "both.secret.test", "x.sub.mine.test", "unknown.mine.test"):
        for k in ("key", "zip", "fullchain"):
            assert u.get(f"/certs/{ids[n]}/file/{k}").status_code == 404
        assert u.get(f"/api/certs/{ids[n]}").status_code == 404
        for a, d in (("pfx", {"password": "abcd1234"}), ("renew", {}), ("toggle", {}), ("delete", {})):
            assert u.post(f"/certs/{ids[n]}/{a}", data=d | {"csrf_token": t}).status_code == 404
    assert u.get(f"/certs/{ids['mine.test']}/file/key").status_code == 200
    assert "boss@private.test" not in u.get("/certs").text
    for d in ("secret.test", "a.mine.test\nb.secret.test", "*.sub.mine.test", "other.test"):
        assert "در دسترس شما نیست" in u.post("/certs", data={"account_id": 1, "domains": d, "csrf_token": t}).text
    assert not started
    u.post("/certs", data={"account_id": 1, "domains": "new.mine.test", "csrf_token": t, "acme_email": "x@y.zz"})
    assert len(started) == 1 and "new.mine.test" in u.get("/certs").text
    assert db.get_setting("acme_email") == "boss@private.test"


def test_admin_sets_domains(world):
    u = world[0]
    put_user("boss2", "admin")
    a = sign_in("boss2"); a.follow_redirects = True
    t = csrf(a)
    assert "www.secret.test" in a.get("/records").text and "both.secret.test" in a.get("/certs").text
    with db.conn() as c:
        uid = c.execute("SELECT id FROM users WHERE username='lim'").fetchone()[0]
    zones = lambda: sqlite3.connect(db.db_path()).execute("SELECT zones FROM users WHERE username='lim'").fetchone()[0]
    edit = lambda **k: a.post(f"/users/{uid}/edit", data={"role": "operator", "enabled": "1", "csrf_token": t} | k).text
    assert "حداقل یک دامنه" in edit(limit="1") and zones() == "mine.test"
    edit(limit="1", zones=["Secret.test"])  # counts at once, in the open session
    assert "www.secret.test" in u.get("/records").text and "www.mine.test" not in u.get("/records").text
    edit(limit="1", zones=["secret.test", "mine.test"])
    assert zones() == "mine.test secret.test" and "both.secret.test" in u.get("/certs").text
    edit()
    assert zones() is None and "www.sub.mine.test" in u.get("/records").text
    edit(role="admin", limit="1", zones=["mine.test"])
    assert zones() is None
    h = a.get("/history?kind=user").text
    assert "mine.test → secret.test" in h


def test_upgrade_from_1_5(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    db.init()
    with db.conn() as c:
        for tbl, col in (("users", "zones"), ("certificates", "zones"), ("events", "zone")):
            c.execute(f"ALTER TABLE {tbl} DROP COLUMN {col}")
        c.execute("INSERT INTO accounts(name,token_enc,created_at) VALUES ('a','x','t')")
        c.execute("INSERT INTO users(username,password,created_at,role) VALUES ('u','x','t','operator')")
        c.execute("INSERT INTO records(account_id,zone_id,zone_name,name,type,created_at) VALUES (1,'z','Mine.test','www.mine.test','A','t')")
        c.execute("INSERT INTO events(at,kind,record) VALUES ('t','updated','www.mine.test (A)'), ('t','login',NULL)")
    db.init()
    with db.conn() as c:
        assert c.execute("SELECT zones FROM users").fetchone()[0] is None
        assert [r[0] for r in c.execute("SELECT zone FROM events ORDER BY id")] == ["mine.test", None]
