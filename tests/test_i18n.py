"""Every Persian text must have English, and no page may show Persian in English mode."""
import ast, re
from pathlib import Path
from fastapi.testclient import TestClient
from tests.test_app import csrf
from app import db, i18n
from app.main import app

APP = Path(__file__).parent.parent / "app"
FA = re.compile("[\u0600-\u06FF]")


def test_templates_have_english():
    bad = []
    for p in (APP / "templates").glob("*.html"):
        s = p.read_text()
        keys = [a or b for a, b in re.findall(r"""_\((?:"([^"]*)"|'([^']*)')""", s)]
        bad += [(p.name, k) for k in keys if FA.search(k) and k not in i18n.EN]
        rest = re.sub(r"""_\((?:"[^"]*"|'[^']*')""", "", s).replace("'فارسی' if lang", "")
        bad += [(p.name, m) for m in re.findall(".*[\u0600-\u06FF].*", rest)]
    assert not bad


def test_code_messages_have_english():
    """Each string literal in the code, with f-string values filled in, must come out without Persian."""
    bad = []
    for p in APP.glob("*.py"):
        if p.name == "i18n.py":
            continue
        tree = ast.parse(p.read_text())
        inner = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in ast.walk(n)} - \
                {id(n) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr)}
        for n in ast.walk(tree):
            if id(n) in inner:
                continue
            if isinstance(n, ast.JoinedStr):
                t = "".join(v.value if isinstance(v, ast.Constant) else "xyz" for v in n.values)
            elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                t = n.value
            else:
                continue
            if t.startswith("UPDATE ") or t.startswith("[\\s"):  # SQL holding a text (checked below), a regex
                assert all(i18n.tr(v, "en") != v for v in re.findall(r"(?:log|last_error)='([^']*[\u0600-\u06FF][^']*)'", t))
                continue
            if FA.search(t) and FA.search(i18n.tr(t, "en")):
                bad.append((p.name, n.lineno, t))
    assert not bad


def test_stored_text():
    t = lambda s: i18n.tr(s, "en")
    assert t("دستی، توسط admin · TTL: 1 → 300 · پروکسی: True → False") == "By hand, by admin · TTL: 1 → 300 · Proxy: True → False"
    assert t("صدور، توسط خودکار · آزمایشی") == "Issued, by Automatic · Staging"
    assert t("9109: Invalid access token") == "9109: Invalid access token"
    assert i18n.tr_log("10:02:15 2 رکورد TXT ساخته شد: _acme-challenge.a.com\nدر صف", "en") == \
        "10:02:15 TXT records created (2): _acme-challenge.a.com\nQueued"
    assert i18n.tr("خطا: x", "fa") == "خطا: x"


def test_switch_and_english_pages():
    c = TestClient(app)
    r = c.get("/login")
    assert 'lang="fa" dir="rtl"' in r.text
    for evil in ("//evil.com", "/\\evil.com", "https://evil.com"):
        assert c.get("/lang/en", params={"next": evil}, follow_redirects=False).headers["location"] == "/"
    assert c.get("/lang/xx").status_code == 404
    assert c.get("/lang/en", params={"next": "/login"}, follow_redirects=False).headers["location"] == "/login"
    assert 'lang="en" dir="ltr"' in c.get("/login").text
    c.post("/login", data={"username": "admin", "password": "bad", "csrf_token": csrf(c, "/login")})
    c.post("/login", data={"username": "admin", "password": "secret123", "csrf_token": csrf(c, "/login")})
    with db.conn() as cx:
        cx.execute("""INSERT INTO certificates(account_id, domains, status, last_error, log, created_at)
                      VALUES (1, '["a.example.com"]', 'error', 'تأیید نشد — a: no TXT', '10:00:00 در صف', ?)""", (db.now(),))
    for path in ("/", "/records", "/dns", "/certs", "/accounts", "/history", "/settings", "/users"):
        r = c.get(path)
        assert r.status_code == 200 and 'dir="ltr"' in r.text, path
        html = re.sub(r"const I18N = .*", "", r.text).replace(">فارسی<", "")
        left = [l.strip()[:200] for l in html.split("\n") if FA.search(re.sub(r'_\("[^"]*"', "", l))]
        assert not left, (path, left)
    h = {"X-CSRF-Token": csrf(c)}
    assert c.post("/certs", data={"account_id": "1", "domains": "bad!", "csrf_token": h["X-CSRF-Token"]}).text.count("The name “bad!” is not valid") == 1
    assert "CSRF token mismatch — reload the page" in c.post("/api/dns", json={}).text
    # the default language also counts for people without a choice of their own
    c.post("/settings", data={"csrf_token": h["X-CSRF-Token"], "lang": "en", "ipv4_enabled": "1", "ipv6_enabled": "1"})
    assert 'lang="en"' in TestClient(app).get("/login").text
    db.set_settings({"lang": "fa"})
