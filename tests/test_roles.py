"""Every route with every role. A new route has to be added to the table here, so nobody forgets to decide."""
import re
import sqlite3
from fastapi.testclient import TestClient
from tests.test_app import csrf
from app import acme_le, db, main, sync
from app.main import app

V, O, A = "viewer", "operator", "admin"
OPEN = {("GET", "/login"), ("POST", "/login"), ("POST", "/logout"), ("GET", "/healthz"), ("GET", "/favicon.ico"), ("GET", "/lang/{code}")}
NEEDS = {
    ("GET", "/"): V, ("POST", "/sync"): O,
    ("GET", "/accounts"): A, ("POST", "/accounts"): A, ("POST", "/accounts/{acc_id}/test"): A, ("POST", "/accounts/{acc_id}/delete"): A,
    ("GET", "/api/zones"): V, ("GET", "/api/records"): V, ("GET", "/dns"): V,
    ("POST", "/api/dns"): O, ("POST", "/api/dns/{record_id}"): O, ("POST", "/api/dns/{record_id}/delete"): O,
    ("GET", "/certs"): V, ("GET", "/api/certs/{cid}"): V, ("POST", "/certs"): O, ("POST", "/certs/{cid}/renew"): O,
    ("POST", "/certs/{cid}/toggle"): O, ("POST", "/certs/{cid}/delete"): O, ("GET", "/certs/{cid}/file/{kind}"): O,
    ("POST", "/certs/{cid}/pfx"): O, ("POST", "/settings/certs"): A,
    ("GET", "/records"): V, ("POST", "/records"): O, ("POST", "/records/import"): O, ("POST", "/records/{rid}/toggle"): O,
    ("POST", "/records/{rid}/delete"): O, ("GET", "/history"): V,
    ("GET", "/settings"): V, ("POST", "/settings"): A, ("POST", "/settings/telegram-test"): A, ("POST", "/settings/password"): V,
    ("GET", "/users"): A, ("POST", "/users"): A, ("POST", "/users/{uid}/edit"): A, ("POST", "/users/{uid}/delete"): A,
}
FORM = {"username": "x", "password": "longpass1", "password2": "longpass1", "role": "viewer", "name": "x", "token": "x",
        "account_id": "1", "zone": "z|a.com", "domains": "a.com", "field": "enabled", "current": "x", "new": "x", "new2": "x"}


def put_user(name, role, pw="longpass1"):
    with db.conn() as c:
        c.execute("DELETE FROM users WHERE username=?", (name,))
        c.execute("INSERT INTO users(username,password,created_at,role) VALUES (?,?,?,?)", (name, db.hash_password(pw), db.now(), role))


def sign_in(name, pw="longpass1"):
    main._fails.clear()
    c = TestClient(app, follow_redirects=False)
    r = c.post("/login", data={"username": name, "password": pw, "csrf_token": csrf(c, "/login")})
    c.ok = r.headers["location"] == "/"
    return c


def call(c, method, path, kind="key"):
    url = path.replace("{kind}", kind)
    url = re.sub(r"\{\w+\}", "9999", url)
    if method == "GET":
        return c.get(url, params={"account": 9999, "zone_id": "z"})
    return c.post(url, json={}) if path.startswith("/api/") else c.post(url, data=FORM)


def test_every_route_with_every_role():
    routes = {(m, r.path) for r in app.routes if hasattr(r, "methods") for m in r.methods if m != "HEAD"}
    assert routes - OPEN == set(NEEDS)
    out = TestClient(app, follow_redirects=False)
    for m, p in NEEDS:
        r = call(out, m, p)
        assert r.status_code == 303 and r.headers["location"] == "/login", (m, p, r.status_code)
    for role in (V, O, A):
        put_user("u-" + role, role)
        c = sign_in("u-" + role)
        assert c.ok
        for (m, p), need in NEEDS.items():
            r = call(c, m, p)  # no CSRF token: allowed calls stop at 400 and change nothing
            denied = main.RANK[role] < main.RANK[need]
            assert (r.status_code == 403) == denied, (role, m, p, r.status_code)
            assert r.status_code != 303, (role, m, p)
        # the public part of a certificate is not secret
        assert call(c, "GET", "/certs/{cid}/file/{kind}", "fullchain").status_code == 404


def test_pages_hide_what_is_not_allowed():
    v, o, a = (sign_in("u-" + r) for r in (V, O, A))
    for p in ("/", "/records", "/dns", "/certs", "/settings", "/history"):
        forms = set(re.findall(r'action="([^"]+)"', v.get(p).text)) - {"/logout", "/settings/password", "/history"}
        assert not forms, (p, forms)
    assert 'href="/users"' not in o.get("/").text and 'href="/accounts"' not in o.get("/").text
    assert 'action="/settings"' not in o.get("/settings").text and 'action="/certs"' in o.get("/certs").text
    assert 'href="/users"' in a.get("/").text and 'action="/settings"' in a.get("/settings").text
    assert "CAN_EDIT = false" in v.get("/dns").text and "CAN_EDIT = true" in o.get("/dns").text


def test_manage_users():
    a = sign_in("u-admin")
    a.follow_redirects = True
    t = csrf(a)
    new = {"username": "Sara", "password": "longpass1", "password2": "longpass1", "role": "viewer", "csrf_token": t}
    assert "کاربر Sara ساخته شد" in a.post("/users", data=new).text
    assert "قبلاً ساخته شده" in a.post("/users", data=new | {"username": "sara"}).text
    assert "هر دو بار یکسان" in a.post("/users", data=new | {"username": "bob", "password2": "other"}).text
    assert "۲ تا ۴۰" in a.post("/users", data=new | {"username": "<b>x"}).text
    assert a.post("/users", data=new | {"username": "bob", "role": "root"}).status_code == 400
    with db.conn() as c:
        ids = {r["username"]: r["id"] for r in c.execute("SELECT * FROM users")}
    s = sign_in("sara")
    assert s.ok and s.get("/accounts").status_code == 403
    edit = lambda uid, **k: a.post(f"/users/{uid}/edit", data={"role": "viewer", "enabled": "1", "csrf_token": t} | k)
    # a new role counts at once, in the same session
    edit(ids["Sara"], role="operator")
    assert s.post("/certs", data=FORM).status_code == 400
    # a new password signs the user out
    edit(ids["Sara"], password="another-pass", password2="another-pass")
    assert s.get("/").status_code == 303 and not sign_in("Sara").ok
    s = sign_in("Sara", "another-pass")
    assert s.ok
    edit(ids["Sara"], enabled="")
    assert s.get("/").status_code == 303 and not sign_in("Sara", "another-pass").ok
    edit(ids["Sara"])
    assert s.get("/").status_code == 303  # enabling again does not revive the old session
    s = sign_in("Sara", "another-pass")
    assert "حذف شد" in a.post(f"/users/{ids['Sara']}/delete", data={"csrf_token": t}).text
    a.post("/users", data=new)
    assert s.get("/").status_code == 303  # nor does a new user with the old name
    # nobody can lock themself out
    for r in (edit(ids["u-admin"]), edit(ids["u-admin"], enabled=""), a.post(f"/users/{ids['u-admin']}/delete", data={"csrf_token": t})):
        assert "حساب خودتان" in r.text
    assert a.get("/users").status_code == 200


def test_own_password():
    c, other = sign_in("u-viewer"), sign_in("u-viewer")
    c.post("/settings/password", data={"current": "longpass1", "new": "brand-new-1", "new2": "brand-new-1", "csrf_token": csrf(c)})
    assert c.get("/").status_code == 200 and other.get("/").status_code == 303


def test_old_database_keeps_its_admin(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    c = sqlite3.connect(tmp_path / "ddns.db")
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, created_at TEXT NOT NULL)")
    c.execute("INSERT INTO users(username,password,created_at) VALUES ('boss','x','t')")
    c.commit(); c.close()
    db.init(); db.init()
    with db.conn() as c:
        assert tuple(c.execute("SELECT role, enabled, session_no FROM users").fetchone()) == ("admin", 1, 0)
