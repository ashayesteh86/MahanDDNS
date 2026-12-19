import json, os, re, tempfile
os.environ["DATA_DIR"] = tempfile.mkdtemp()
os.environ["DDNS_NO_LOOP"] = "1"
os.environ["DDNS_FORCE_IPV4"] = "203.0.113.7"
os.environ["DDNS_FORCE_IPV6"] = "2001:db8::7"

import httpx, respx
from fastapi.testclient import TestClient
from app import db, sync
from app.main import app

CF = "https://api.cloudflare.com/client/v4"
ZONE = {"id": "z1", "name": "example.com", "status": "active"}


def ok(result, info=None):
    b = {"success": True, "errors": [], "result": result}
    if info: b["result_info"] = info
    return httpx.Response(200, json=b)


def csrf(c, path="/"):
    return re.search(r'name="csrf_token" value="([^"]+)"', c.get(path).text).group(1)


def login(c):
    t = csrf(c, "/login")
    r = c.post("/login", data={"username": "admin", "password": "secret123", "password2": "secret123", "code": "bad",
                               "csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and c.get("/", follow_redirects=False).status_code == 303
    from app.main import setup_code
    r = c.post("/login", data={"code": setup_code(), "username": "admin", "password": "secret123", "password2": "secret123", "csrf_token": t},
               follow_redirects=False)
    assert r.status_code == 303


def test_fqdn():
    assert sync.fqdn("@", "a.com") == "a.com"
    assert sync.fqdn("vpn", "a.com") == "vpn.a.com"
    assert sync.fqdn("vpn.a.com.", "a.com") == "vpn.a.com"


@respx.mock
def test_full_flow():
    c = TestClient(app)
    assert c.get("/", follow_redirects=False).status_code == 303
    login(c)
    # bad csrf rejected
    assert c.post("/sync", data={"csrf_token": "x"}).status_code == 400

    respx.get(f"{CF}/user/tokens/verify").mock(return_value=ok({"status": "active"}))
    respx.get(f"{CF}/zones").mock(return_value=ok([ZONE], {"total_pages": 1}))
    t = csrf(c, "/accounts")
    r = c.post("/accounts", data={"name": "test", "token": "tok", "csrf_token": t}, follow_redirects=True)
    assert "1 زون" in r.text

    # A record exists with old IP, AAAA missing -> update + create
    respx.get(f"{CF}/zones/z1/dns_records", params={"type": "A"}).mock(
        return_value=ok([{"id": "r1", "content": "198.51.100.1", "proxied": False, "ttl": 1}]))
    respx.get(f"{CF}/zones/z1/dns_records", params={"type": "AAAA"}).mock(return_value=ok([]))
    patch = respx.patch(f"{CF}/zones/z1/dns_records/r1").mock(return_value=ok({"id": "r1"}))
    post = respx.post(f"{CF}/zones/z1/dns_records").mock(return_value=ok({"id": "r2"}))
    t = csrf(c, "/records")
    r = c.post("/records", data={"account_id": "1", "zone": "z1|example.com", "name": "home", "type_a": "1",
                                 "type_aaaa": "1", "ttl": "1", "create_missing": "1", "csrf_token": t},
               follow_redirects=True)
    assert "home.example.com" in r.text
    assert patch.call_count == 1 and b"203.0.113.7" in patch.calls[0].request.content
    assert post.call_count == 1 and b"2001:db8::7" in post.calls[0].request.content
    with db.conn() as cx:
        rows = cx.execute("SELECT type, status, last_ip, cf_record_id FROM records ORDER BY type").fetchall()
    assert [tuple(x) for x in rows] == [("A", "ok", "203.0.113.7", "r1"), ("AAAA", "ok", "2001:db8::7", "r2")]

    # next normal cycle: nothing changed, no Cloudflare calls
    before = len(respx.calls)
    res = sync.run_once()
    assert res["changes"] == [] and len(respx.calls) == before

    # IP changes -> record re-read by id and patched
    os.environ["DDNS_FORCE_IPV4"] = "203.0.113.99"
    respx.get(f"{CF}/zones/z1/dns_records/r1").mock(
        return_value=ok({"id": "r1", "content": "203.0.113.7", "proxied": False, "ttl": 1}))
    res = sync.run_once()
    assert res["changes"] == ["home.example.com (A): 203.0.113.7 → 203.0.113.99"]
    assert b"203.0.113.99" in patch.calls[-1].request.content

    # Cloudflare error -> record marked error, history has it
    respx.get(f"{CF}/zones/z1/dns_records/r1").mock(
        return_value=httpx.Response(403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}))
    os.environ["DDNS_FORCE_IPV4"] = "203.0.113.100"
    res = sync.run_once()
    assert res["errors"] and "Authentication error" in res["errors"][0]
    assert "Authentication error" in c.get("/history").text
    for p in ("/", "/records", "/accounts", "/settings", "/history?kind=error"):
        assert c.get(p).status_code == 200, p


@respx.mock
def test_list_and_import():
    os.environ["DDNS_FORCE_IPV4"] = "203.0.113.50"
    c = TestClient(app)
    t = csrf(c, "/login")
    from app.main import has_users
    if has_users():
        c.post("/login", data={"username": "admin", "password": "secret123", "csrf_token": t})
    respx.get(f"{CF}/zones/z1/dns_records", params={"per_page": "100", "page": "1"}).mock(return_value=ok([
        {"id": "x1", "name": "mail.example.com", "type": "A", "content": "198.51.100.9", "proxied": False, "ttl": 300},
        {"id": "x2", "name": "example.com", "type": "MX", "content": "mail.example.com", "ttl": 1},
        {"id": "r1", "name": "home.example.com", "type": "A", "content": "203.0.113.50", "proxied": False, "ttl": 1},
    ], {"total_pages": 1}))
    d = c.get("/api/records", params={"account": 1, "zone_id": "z1"}).json()
    assert [r["name"] for r in d["records"]] == ["example.com", "home.example.com", "mail.example.com"]
    assert {r["name"]: r["managed"] for r in d["records"]}["home.example.com"] is True
    assert d["ipv4"]

    respx.get(f"{CF}/zones/z1/dns_records/x1").mock(
        return_value=ok({"id": "x1", "content": "198.51.100.9", "proxied": False, "ttl": 300}))
    patch = respx.patch(f"{CF}/zones/z1/dns_records/x1").mock(return_value=ok({"id": "x1"}))
    t = csrf(c, "/records")
    r = c.post("/records/import", data={"account_id": "1", "zone": "z1|example.com", "csrf_token": t,
                                        "pick": ["x1|A|mail.example.com|0|300", "x2|MX|example.com|0|1", "x9|A|evil.other.com|0|1"]},
               follow_redirects=True)
    assert "1 رکورد به DDNS" in r.text
    assert patch.call_count == 1 and b'"ttl":300' in patch.calls[0].request.content.replace(b" ", b"")
    with db.conn() as cx:
        assert cx.execute("SELECT status FROM records WHERE name='mail.example.com'").fetchone()[0] == "ok"
        assert cx.execute("SELECT COUNT(*) FROM records WHERE name='evil.other.com'").fetchone()[0] == 0


@respx.mock
def test_manual_dns():
    c = TestClient(app)
    c.post("/login", data={"username": "admin", "password": "secret123", "csrf_token": csrf(c, "/login")})
    h = {"X-CSRF-Token": csrf(c)}
    b = {"account": 1, "zone_id": "z1"}
    url = f"{CF}/zones/z1/dns_records"
    respx.get(f"{CF}/zones").mock(return_value=ok([ZONE], {"total_pages": 1}))
    post = respx.post(url).mock(side_effect=lambda r: ok({"id": "n", **json.loads(r.content)}))
    sent = lambda route: json.loads(route.calls[-1].request.content)

    assert c.post("/api/dns", json=b).status_code == 400  # no CSRF header
    for bad in ({"type": "A", "name": "w", "content": "::1"}, {"type": "TXT", "name": "w", "content": " "},
                {"type": "MX", "name": "@", "content": "m.example.com", "priority": ""}, {"type": "A", "name": "a b", "content": "1.1.1.1"}):
        assert c.post("/api/dns", json=b | bad, headers=h).status_code == 400, bad
    assert post.call_count == 0

    assert c.post("/api/dns", json=b | {"type": "MX", "name": "@", "content": "m.example.com", "priority": "0", "ttl": 300}, headers=h).json() == {"ok": True}
    assert sent(post) == {"type": "MX", "name": "example.com", "ttl": 300, "comment": "", "content": "m.example.com", "priority": 0}
    srv = {"priority": 0, "weight": 5, "port": 5061, "target": "sip.example.com"}
    assert c.post("/api/dns", json=b | {"type": "SRV", "name": "_sip._tls", "data": srv}, headers=h).status_code == 200
    assert sent(post)["data"] == srv and "content" not in sent(post)

    # edit: proxied forces automatic TTL, a stale form is refused
    old = {"id": "c1", "type": "CNAME", "name": "www.example.com", "content": "a.com", "ttl": 300, "proxied": False, "modified_on": "t1"}
    respx.get(f"{url}/c1").mock(return_value=ok(old))
    patch = respx.patch(f"{url}/c1").mock(side_effect=lambda r: ok({**old, **json.loads(r.content)}))
    edit = b | {"name": "www", "content": "b.com", "ttl": 300, "proxied": True}
    assert c.post("/api/dns/c1", json=edit | {"modified_on": "t0"}, headers=h).status_code == 409
    assert patch.call_count == 0
    assert c.post("/api/dns/c1", json=edit | {"modified_on": "t1"}, headers=h).status_code == 200
    assert sent(patch)["content"] == "b.com" and sent(patch)["ttl"] == 1

    # a DDNS record: IP and delete are refused, TTL is allowed and remembered; a twin with the same name is free
    own = {"id": "x1", "type": "A", "name": "mail.example.com", "content": "203.0.113.50", "ttl": 300, "proxied": False, "modified_on": "t1"}
    respx.get(f"{url}/x1").mock(return_value=ok(own))
    patch = respx.patch(f"{url}/x1").mock(return_value=ok(own))
    e = b | {"name": "mail", "content": "8.8.8.8", "ttl": 600, "modified_on": "t1"}
    assert c.post("/api/dns/x1", json=e, headers=h).status_code == 409
    assert c.post("/api/dns/x1/delete", json=b, headers=h).status_code == 409
    assert c.post("/api/dns/x1", json=e | {"content": "203.0.113.50"}, headers=h).status_code == 200
    with db.conn() as cx:
        assert cx.execute("SELECT ttl FROM records WHERE name='mail.example.com'").fetchone()[0] == 600
    respx.get(f"{url}/x7").mock(return_value=ok(own | {"id": "x7"}))
    rm = respx.delete(f"{url}/x7").mock(return_value=ok({"id": "x7"}))
    assert c.post("/api/dns/x7/delete", json=b, headers=h).status_code == 200 and rm.call_count == 1

    # Cloudflare's own message reaches the user, history shows the edits
    respx.post(url).mock(return_value=httpx.Response(400, json={"success": False, "errors": [{"code": 81057, "message": "already exists"}]}))
    r = c.post("/api/dns", json=b | {"type": "TXT", "name": "t", "content": "x"}, headers=h)
    assert r.status_code == 502 and "already exists" in r.json()["error"]
    t = c.get("/history").text
    assert "ویرایش دستی" in t and "حذف دستی" in t and c.get("/dns").status_code == 200


def _fake_chain(names):
    """A leaf signed by a made-up intermediate, like a Let's Encrypt chain."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from app import acme_le
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"), x509.NameAttribute(NameOID.COMMON_NAME, "R99")])
    now = datetime.now(timezone.utc)
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=900))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(ca_key, hashes.SHA256()))
    key_pem = acme_le.new_key("rsa2048")
    key = serialization.load_pem_private_key(key_pem, None)
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(4242)
            .not_valid_before(now).not_valid_after(now + timedelta(days=10))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False).sign(ca_key, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()
    return pem(leaf) + pem(ca), key_pem.decode()


def test_domains_and_zones():
    from app import acme_le
    import pytest
    assert acme_le.clean_domains("Example.com\n*.example.com, example.com.") == ["example.com", "*.example.com"]
    for bad in ("", "a..com", "*.*.a.com", "foo bar_x.com", "a.*.com"):
        with pytest.raises(ValueError):
            acme_le.clean_domains(bad)
    zones = [{"id": "1", "name": "example.com"}, {"id": "2", "name": "sub.example.com"}]
    assert acme_le.zone_for("*.example.com", zones)["id"] == "1"
    assert acme_le.zone_for("x.sub.example.com", zones)["id"] == "2"
    assert acme_le.zone_for("notexample.com", zones) is None


def test_certs_page_and_pfx(monkeypatch):
    from app import acme_le
    from cryptography.hazmat.primitives.serialization import pkcs12
    c = TestClient(app)
    c.post("/login", data={"username": "admin", "password": "secret123", "csrf_token": csrf(c, "/login")})
    started = []

    def fake_start(cid, by):  # stands in for Let's Encrypt
        started.append(cid)
        with db.conn() as cx:
            row = cx.execute("SELECT * FROM certificates WHERE id=?", (cid,)).fetchone()
        full, key = _fake_chain(json.loads(row["domains"]))
        info = acme_le.cert_info(full)
        with db.conn() as cx:
            cx.execute("UPDATE certificates SET status='ok', cert_pem=?, key_enc=?, not_after=?, issuer=?, log='ok' WHERE id=?",
                       (full, db.encrypt(key), info["not_after"], info["issuer"], cid))
            row = cx.execute("SELECT * FROM certificates WHERE id=?", (cid,)).fetchone()
        acme_le.write_files(row)
    monkeypatch.setattr(acme_le, "start", fake_start)

    t = csrf(c, "/certs")
    r = c.post("/certs", data={"account_id": "1", "domains": "bad domain!", "csrf_token": t}, follow_redirects=True)
    assert "درست نیست" in r.text and not started
    r = c.post("/certs", data={"account_id": "1", "domains": "example.com\n*.example.com", "key_type": "rsa2048",
                               "env": "staging", "auto_renew": "1", "csrf_token": t}, follow_redirects=True)
    assert started == [1] and "*.example.com" in r.text and "آزمایشی" in r.text and "R99" in r.text
    assert c.post("/certs", data={"account_id": "1", "domains": "a.com", "key_type": "dsa", "csrf_token": t}).status_code == 400

    # files on disk, key private
    d = db.DATA_DIR / "certs" / "1-example.com"
    assert (d / "privkey.pem").stat().st_mode & 0o077 == 0 and "BEGIN CERTIFICATE" in (d / "chain.pem").read_text()

    assert c.get("/certs/1/file/fullchain").text.count("BEGIN CERTIFICATE") == 2
    assert "PRIVATE KEY" in c.get("/certs/1/file/key").text
    assert c.get("/certs/1/file/zip").content[:2] == b"PK"
    assert c.get("/certs/1/file/nope").status_code == 404

    # PFX: modern and legacy both open with the password and carry key + leaf + chain
    assert c.post("/certs/1/pfx", data={"password": "pw1234", "csrf_token": "x"}).status_code == 400
    for legacy in ("", "1"):
        r = c.post("/certs/1/pfx", data={"password": "pw1234", "legacy": legacy, "csrf_token": t})
        assert r.status_code == 200 and "example.com.pfx" in r.headers["content-disposition"]
        p = pkcs12.load_pkcs12(r.content, b"pw1234")
        assert p.key is not None and p.cert is not None and len(p.additional_certs) == 1
    import pytest
    with pytest.raises(ValueError):
        pkcs12.load_pkcs12(r.content, b"wrong")

    # 10 days left -> due for renewal; error tried just now -> wait
    assert acme_le.due() == [1]
    with db.conn() as cx:
        cx.execute("UPDATE certificates SET status='error', last_attempt=? WHERE id=1", (db.now(),))
    assert acme_le.due() == []

    r = c.post("/certs/1/delete", data={"csrf_token": t}, follow_redirects=True)
    assert "حذف شد" in r.text and not d.exists()


def test_favicon():
    c = TestClient(app)
    r = c.get("/favicon.ico")
    assert r.status_code == 200 and r.content[:4] == b"\0\0\1\0"
    page = c.get("/login").text
    for path in ("/favicon.ico", "/static/favicon.svg", "/static/apple-touch-icon.png"):
        assert f'href="{path}"' in page and c.get(path).status_code == 200
