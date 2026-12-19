"""Mahan DDNS web panel."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Body, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import cloudflare as cf
from . import acme_le, db, i18n, sync

VERSION = "1.6.1"
BASE = Path(__file__).parent
TZ = ZoneInfo(os.environ.get("TZ", "Asia/Dubai"))
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

db.init()
_stop = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if os.environ.get("DDNS_NO_LOOP") != "1":
        threading.Thread(target=sync.loop, args=(_stop,), daemon=True, name="ddns-loop").start()
        threading.Thread(target=acme_le.renew_loop, args=(_stop,), daemon=True, name="cert-renew").start()
    yield
    _stop.set()
    sync.wake()
    acme_le._wake.set()


app = FastAPI(title="Mahan DDNS", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=db.session_secret(), session_cookie="mahan_ddns",
                   same_site="strict", https_only=os.environ.get("COOKIE_SECURE") == "1", max_age=12 * 3600)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
tpl = Jinja2Templates(directory=BASE / "templates")


def fmt_time(ts: str | None) -> str:
    if not ts:
        return "—"
    try:
        return datetime.fromisoformat(ts).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return ts


tpl.env.filters["t"] = fmt_time
tpl.env.globals["version"] = VERSION
tpl.env.globals["LANGS"] = i18n.LANGS
tpl.env.globals["fqdn"] = sync.fqdn

STATUS = {"ok": ("به‌روز", "idle"), "error": ("خطا", "talk"), "pending": ("در انتظار", "ring"),
          "no_ip": ("IP ندارد", "off"), "off": ("خاموش", "off")}
tpl.env.globals["STATUS"] = STATUS


# ---- auth helpers --------------------------------------------------------

class NeedLogin(Exception):
    pass


@app.exception_handler(NeedLogin)
async def _need_login(request: Request, exc: NeedLogin):
    return RedirectResponse("/login", status_code=303)


def has_users() -> bool:
    with db.conn() as c:
        return c.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None


def setup_code() -> str:
    """One-time code needed to create the first admin; printed to the container log and kept in DATA_DIR."""
    p = db.DATA_DIR / "setup-code.txt"
    if not p.exists():
        p.write_text(secrets.token_hex(4))
        p.chmod(0o600)
    return p.read_text().strip()


if not has_users():
    logging.getLogger("ddns").warning("No admin yet. First-run setup code: %s", setup_code())


ROLES = {"admin": "مدیر", "operator": "اپراتور", "viewer": "فقط مشاهده"}
RANK = {"viewer": 0, "operator": 1, "admin": 2}


class NoAccess(Exception):
    pass


@app.exception_handler(NoAccess)
async def _no_access(request: Request, exc: NoAccess):
    if request.url.path.startswith("/api/"):
        return api_error(request, "سطح دسترسی شما اجازهٔ این کار را نمی‌دهد", 403)
    r = page(request, "noaccess.html")
    r.status_code = 403
    return r


def user(request: Request, need: str = "") -> str:
    """The signed-in user's name. Every route calls this: reading needs a viewer, anything that changes something needs
    an operator, unless the route names another role. The database is asked each time, so a disabled user, a new role
    or a new password counts at once."""
    with db.conn() as c:
        row = c.execute("SELECT username, role, session_no, zones FROM users WHERE username=? AND enabled=1",
                        (request.session.get("user") or "",)).fetchone()
    if not row or row["session_no"] != request.session.get("no", 0):
        raise NeedLogin()
    request.state.role = row["role"]
    limited = row["zones"] is not None and row["role"] != "admin"
    request.state.zones = set(row["zones"].split()) if limited else None
    if RANK.get(row["role"], -1) < RANK[need or ("viewer" if request.method in ("GET", "HEAD") else "operator")]:
        raise NoAccess()
    return row["username"]


def scope(request: Request) -> set[str] | None:
    """The zones this user may touch; None = all. Only valid after user()."""
    return request.state.zones


def sees(request: Request, zones: str | None) -> bool:
    """May this user see something that belongs to these zones (names joined by spaces)? Unknown zones: only when
    the user is not limited."""
    allowed = scope(request)
    return allowed is None or (bool(zones) and set(zones.lower().split()) <= allowed)


def csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = request.session["csrf"] = secrets.token_urlsafe(24)
    return tok


def check_csrf(request: Request, token: str) -> None:
    if not token or not secrets.compare_digest(token, request.session.get("csrf", "")):
        raise HTTPException(400, i18n.tr("CSRF token mismatch — صفحه را تازه کنید", lang_of(request)))


def lang_of(request: Request) -> str:
    """The reader's own choice (cookie), else the panel's default language."""
    lang = request.cookies.get("mahan_ddns_lang")
    return lang if lang in i18n.LANGS else db.get_setting("lang")


def page(request: Request, name: str, **ctx) -> HTMLResponse:
    lang = lang_of(request)
    ctx.update(lang=lang, _=lambda text, *args: i18n.tr(text, lang, *args), _log=lambda text: i18n.tr_log(text, lang),
               catalog=i18n.EN if lang == "en" else {})
    role = getattr(request.state, "role", "")
    ctx.update(role=role, can_edit=RANK.get(role, -1) >= RANK["operator"], is_admin=role == "admin", ROLES=ROLES,
               my_zones=sorted(getattr(request.state, "zones", None) or []))
    ctx.update(request=request, csrf=csrf(request), user=request.session.get("user"),
               flash=request.session.pop("flash", None), active=ctx.get("active", ""))
    if ctx["flash"]:
        ctx["flash"]["msg"] = i18n.tr(ctx["flash"]["msg"], lang)
    return tpl.TemplateResponse(request, name, ctx)


def flash(request: Request, msg: str, kind: str = "ok") -> None:
    request.session["flash"] = {"msg": msg, "kind": kind}


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


@app.get("/lang/{code}")
def set_lang(code: str, next: str = "/"):
    if code not in i18n.LANGS:
        raise HTTPException(404)
    # only a path of this panel: "//host" and "/\\host" would leave it
    r = back(next if re.fullmatch(r"/[A-Za-z0-9_-]*", next) else "/")
    r.set_cookie("mahan_ddns_lang", code, max_age=365 * 86400, samesite="lax", httponly=True)
    return r


# ---- login ---------------------------------------------------------------

_fails: dict[str, list[float]] = {}


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return page(request, "login.html", setup=not has_users())


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), password2: str = Form(""),
          code: str = Form(""), csrf_token: str = Form("")):
    check_csrf(request, csrf_token)
    import time
    ip = request.client.host if request.client else "?"
    recent = [t for t in _fails.get(ip, []) if time.time() - t < 600]
    if len(recent) >= 8:
        flash(request, "تلاش زیاد؛ ۱۰ دقیقه بعد دوباره امتحان کنید", "err")
        return back("/login")
    username = username.strip()
    if not has_users():
        if not secrets.compare_digest(code.strip(), setup_code()):
            _fails[ip] = recent + [time.time()]
            flash(request, "کد راه‌اندازی اشتباه است (در لاگ کانتینر هست)", "err")
            return back("/login")
        if len(password) < 8 or password != password2 or not username:
            flash(request, "رمز باید حداقل ۸ حرف و هر دو بار یکسان باشد", "err")
            return back("/login")
        with db.conn() as c:
            c.execute("INSERT INTO users(username, password, created_at, role) VALUES (?,?,?,'admin')",
                      (username, db.hash_password(password), db.now()))
        db.add_event("login", None, None, None, f"کاربر مدیر {username} ساخته شد")
        (db.DATA_DIR / "setup-code.txt").unlink(missing_ok=True)
    else:
        with db.conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE AND enabled=1", (username,)).fetchone()
        if not row or not db.check_password(password, row["password"]):
            _fails[ip] = recent + [time.time()]
            flash(request, "نام کاربری یا رمز اشتباه است", "err")
            return back("/login")
        username = row["username"]
    _fails.pop(ip, None)
    with db.conn() as c:
        c.execute("UPDATE users SET last_login=? WHERE username=?", (db.now(), username))
        no = c.execute("SELECT session_no FROM users WHERE username=?", (username,)).fetchone()[0]
    request.session.clear()
    request.session.update(user=username, no=no)
    return back("/")


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    check_csrf(request, csrf_token)
    request.session.clear()
    return back("/login")


# ---- dashboard -----------------------------------------------------------

def load_records(request: Request):
    with db.conn() as c:
        rows = c.execute("""SELECT r.*, a.name AS account_name FROM records r JOIN accounts a ON a.id=r.account_id
                            ORDER BY r.zone_name, r.name, r.type""").fetchall()
    return [r for r in rows if sees(request, r["zone_name"])]


def load_events(request: Request, kinds: tuple, limit: int) -> list:
    """The newest events this user may see. The server's own IP is no secret of a domain."""
    with db.conn() as c:
        rows = c.execute(f"SELECT * FROM events WHERE kind IN ({','.join('?' * len(kinds))}) ORDER BY id DESC", kinds).fetchall()
    return [r for r in rows if r["kind"] == "ip_change" or sees(request, r["zone"])][:limit]


def own_record(request: Request, rid: int):
    with db.conn() as c:
        row = c.execute("SELECT * FROM records WHERE id=?", (rid,)).fetchone()
    if not row or not sees(request, row["zone_name"]):
        raise HTTPException(404)
    return row


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    user(request)
    s = db.get_settings()
    recs = load_records(request)
    events = load_events(request, ("ip_change", "updated", "created", "error"), 8)
    with db.conn() as c:
        n_accounts = c.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
    counts = {"ok": 0, "error": 0, "other": 0}
    for r in recs:
        st = r["status"] if r["enabled"] else "off"
        counts["ok" if st == "ok" else "error" if st == "error" else "other"] += 1
    return page(request, "dashboard.html", active="dash", s=s, recs=recs, events=events, counts=counts,
                n_accounts=n_accounts)


@app.post("/sync")
def sync_now(request: Request, csrf_token: str = Form(""), record_id: int | None = Form(None),
             next: str = Form("/")):
    user(request)
    check_csrf(request, csrf_token)
    res = sync.run_once(only_record=record_id, force=True, zones=scope(request))
    parts = [f"IPv4: {res['ipv4'] or '—'}", f"IPv6: {res['ipv6'] or '—'}", f"{res['checked']} رکورد بررسی شد"]
    if res["changes"]:
        parts.append(f"{len(res['changes'])} تغییر")
    bad = sum(1 for r in load_records(request) if r["enabled"] and r["status"] == "error")
    flash(request, " · ".join(parts) + (f" · {bad} خطا" if bad else ""), "err" if bad else "ok")
    return back(next if next.startswith("/") else "/")


# ---- Cloudflare tokens ---------------------------------------------------

@app.get("/accounts", response_class=HTMLResponse)
def accounts(request: Request):
    user(request, "admin")
    with db.conn() as c:
        rows = c.execute("""SELECT a.*, (SELECT COUNT(*) FROM records r WHERE r.account_id=a.id) AS n
                            FROM accounts a ORDER BY a.id""").fetchall()
    return page(request, "accounts.html", active="accounts", rows=rows)


@app.post("/accounts")
def add_account(request: Request, name: str = Form(...), token: str = Form(...), csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    token = token.strip()
    try:
        status = cf.verify_token(token)
        zones = cf.list_zones(token)
    except Exception as e:
        flash(request, f"توکن پذیرفته نشد: {e}", "err")
        return back("/accounts")
    with db.conn() as c:
        c.execute("INSERT INTO accounts(name, token_enc, created_at, status, checked_at) VALUES (?,?,?,?,?)",
                  (name.strip() or "Cloudflare", db.encrypt(token), db.now(), status, db.now()))
    flash(request, f"توکن ذخیره شد · {len(zones)} زون در دسترس است")
    return back("/accounts")


@app.post("/accounts/{acc_id}/test")
def test_account(request: Request, acc_id: int, csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    with db.conn() as c:
        row = c.execute("SELECT token_enc FROM accounts WHERE id=?", (acc_id,)).fetchone()
    if not row:
        raise HTTPException(404)
    try:
        zones = cf.list_zones(db.decrypt(row["token_enc"]))
        status, msg, kind = "active", f"توکن سالم است · زون‌ها: {', '.join(z['name'] for z in zones) or '—'}", "ok"
    except Exception as e:
        status, msg, kind = f"error: {e}"[:200], f"خطا: {e}", "err"
    with db.conn() as c:
        c.execute("UPDATE accounts SET status=?, checked_at=? WHERE id=?", (status, db.now(), acc_id))
    flash(request, msg, kind)
    return back("/accounts")


@app.post("/accounts/{acc_id}/delete")
def delete_account(request: Request, acc_id: int, csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    with db.conn() as c:
        c.execute("DELETE FROM accounts WHERE id=?", (acc_id,))
    flash(request, "توکن و رکوردهای DDNS وابسته از پنل حذف شدند (در کلودفلر چیزی پاک نشد). "
                   "گواهی‌های SSL آن می‌مانند ولی تا توکن دیگری نگیرند تمدید نمی‌شوند")
    return back("/accounts")


@app.get("/api/zones")
def api_zones(request: Request, account: int):
    user(request)
    with db.conn() as c:
        row = c.execute("SELECT token_enc FROM accounts WHERE id=?", (account,)).fetchone()
    if not row:
        raise HTTPException(404)
    try:
        return {"zones": [z for z in cf.list_zones(db.decrypt(row["token_enc"])) if sees(request, z["name"])]}
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=502)


def managed_row(zone_id: str, rec: dict):
    """The DDNS entry that looks after this Cloudflare record, if any. Several records may share a name and type,
    so the Cloudflare id decides; the name is used only for an entry that has never synced."""
    with db.conn() as c:
        return c.execute("""SELECT * FROM records WHERE zone_id=? AND
                            (cf_record_id=? OR (cf_record_id IS NULL AND name=? AND type=?))""",
                         (zone_id, rec["id"], rec["name"], rec["type"])).fetchone()


@app.get("/api/records")
def api_records(request: Request, account: int, zone_id: str):
    user(request)
    with db.conn() as c:
        row = c.execute("SELECT token_enc FROM accounts WHERE id=?", (account,)).fetchone()
    if not row:
        raise HTTPException(404)
    try:
        if scope(request) is not None:
            find_zone(request, db.decrypt(row["token_enc"]), zone_id)
        recs = cf.list_records(db.decrypt(row["token_enc"]), zone_id)
    except ZoneError as e:
        return api_error(request, e, 403)
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=502)
    for r in recs:
        r["managed"] = managed_row(zone_id, r) is not None
    s = db.get_settings()
    return {"records": recs, "ipv4": s.get("public_ipv4") or "", "ipv6": s.get("public_ipv6") or ""}


# ---- manual DNS management -----------------------------------------------

PROXIABLE = ("A", "AAAA", "CNAME")


@app.get("/dns", response_class=HTMLResponse)
def dns_page(request: Request):
    user(request)
    with db.conn() as c:
        accs = c.execute("SELECT id, name FROM accounts ORDER BY id").fetchall()
    return page(request, "dns.html", active="dns", accounts=accs)


def account_token(acc_id) -> str:
    with db.conn() as c:
        row = c.execute("SELECT token_enc FROM accounts WHERE id=?", (acc_id,)).fetchone()
    if not row:
        raise HTTPException(404)
    return db.decrypt(row["token_enc"])


def record_value(r: dict) -> str:
    pr = r.get("priority")
    return f"{pr} {r.get('content', '')}" if r.get("type") == "MX" and pr is not None else str(r.get("content", ""))


def clean_record(body: dict, rtype: str, zone_name: str) -> dict:
    """Checks the form and returns the Cloudflare payload. Raises ValueError with a message for the user."""
    name = sync.fqdn(str(body.get("name") or "@"), zone_name)
    if any(ch.isspace() for ch in name) or not all(p and len(p) <= 63 for p in name.split(".")):
        raise ValueError("نام رکورد درست نیست")
    try:
        ttl = int(body.get("ttl") or 1)
    except (TypeError, ValueError):
        raise ValueError("TTL درست نیست")
    out: dict = {"type": rtype, "name": name, "ttl": 1 if ttl < 30 else min(ttl, 86400),
                 "comment": str(body.get("comment") or "").strip()}
    if rtype in PROXIABLE:
        out["proxied"] = bool(body.get("proxied"))
        if out["proxied"]:
            out["ttl"] = 1  # Cloudflare only accepts "auto" for proxied records
    if body.get("data") is not None:
        if not isinstance(body["data"], dict) or not body["data"]:
            raise ValueError("داده رکورد درست نیست")
        out["data"] = body["data"]
        return out
    content = str(body.get("content") or "").strip()
    if not content:
        raise ValueError("مقدار رکورد خالی است")
    if rtype in ("A", "AAAA"):
        try:
            ok = ipaddress.ip_address(content).version == (4 if rtype == "A" else 6)
        except ValueError:
            ok = False
        if not ok:
            raise ValueError("برای A یک IPv4 و برای AAAA یک IPv6 معتبر وارد کنید")
    out["content"] = content
    if rtype == "MX":
        try:
            out["priority"] = int(body.get("priority"))
        except (TypeError, ValueError):
            out["priority"] = -1
        if not 0 <= out["priority"] <= 65535:
            raise ValueError("اولویت MX باید عددی بین ۰ تا ۶۵۵۳۵ باشد")
    return out


def api_error(request: Request, msg, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": i18n.tr(msg, lang_of(request))}, status_code=status)


class ZoneError(ValueError):
    pass


def find_zone(request: Request, token: str, zone_id: str) -> str:
    """The zone's name, after checking that the token and this user may use it."""
    for z in cf.list_zones(token):
        if z["id"] == zone_id:
            if not sees(request, z["name"]):
                raise ZoneError("این دامنه در دسترس شما نیست")
            return z["name"]
    raise ZoneError("این دامنه در دسترس توکن نیست")


def check_record_id(record_id: str) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", record_id):  # it becomes part of the Cloudflare address
        raise HTTPException(404)


@app.post("/api/dns")
def dns_create(request: Request, body: dict = Body(...)):
    user(request)
    check_csrf(request, request.headers.get("x-csrf-token", ""))
    token, zone_id = account_token(body.get("account")), str(body.get("zone_id"))
    rtype = str(body.get("type") or "").upper()
    try:
        if not rtype.isalnum():
            raise ValueError("نوع رکورد را انتخاب کنید")
        zone_name = find_zone(request, token, zone_id)
        data = clean_record(body, rtype, zone_name)
        new = cf.create_raw(token, zone_id, data)
    except ValueError as e:
        return api_error(request, e)
    except Exception as e:
        return api_error(request, e, 502)
    db.add_event("dns_create", f"{data['name']} ({rtype})", None, record_value(new), f"دستی، توسط {user(request)}",
                 zone=zone_name)
    return {"ok": True}


@app.post("/api/dns/{record_id}")
def dns_update(request: Request, record_id: str, body: dict = Body(...)):
    user(request)
    check_record_id(record_id)
    check_csrf(request, request.headers.get("x-csrf-token", ""))
    token, zone_id = account_token(body.get("account")), str(body.get("zone_id"))
    with sync._run_lock:  # the DDNS loop must not write the same record half-way through
        try:
            zone_name = find_zone(request, token, zone_id)
            old = cf.get_record(token, zone_id, record_id)
            if old is None:
                return api_error(request, "این رکورد دیگر در کلودفلر نیست؛ فهرست را تازه کنید", 404)
            if body.get("modified_on") != old.get("modified_on"):
                return api_error(request, "این رکورد در این فاصله عوض شده؛ فهرست را تازه کنید و دوباره ویرایش کنید", 409)
            data = clean_record(body, old["type"], zone_name)
            own = managed_row(zone_id, old)
            if own and (data["name"] != old["name"] or data.get("content") != old.get("content")):
                return api_error(request, "نام و IP این رکورد دست DDNS است؛ اول آن را از DDNS بردارید", 409)
            new = cf.patch_raw(token, zone_id, record_id, data)
        except ValueError as e:
            return api_error(request, e)
        except Exception as e:
            return api_error(request, e, 502)
        if own:  # otherwise the next DDNS check would put the old values back
            with db.conn() as c:
                c.execute("UPDATE records SET proxied=?, ttl=? WHERE id=?",
                          (1 if data.get("proxied") else 0, data["ttl"], own["id"]))
    labels = (("name", "نام"), ("ttl", "TTL"), ("proxied", "پروکسی"), ("comment", "توضیح"))
    diff = [f"{fa}: {old.get(k) or '—'} → {data[k] or '—'}" for k, fa in labels
            if k in data and (old.get(k) or "") != (data[k] or "")]
    db.add_event("dns_update", f"{old['name']} ({old['type']})", record_value(old), record_value(new),
                 " · ".join([f"دستی، توسط {user(request)}"] + diff), zone=zone_name)
    return {"ok": True}


@app.post("/api/dns/{record_id}/delete")
def dns_delete(request: Request, record_id: str, body: dict = Body(...)):
    user(request)
    check_record_id(record_id)
    check_csrf(request, request.headers.get("x-csrf-token", ""))
    token, zone_id = account_token(body.get("account")), str(body.get("zone_id"))
    with sync._run_lock:
        try:
            zone_name = find_zone(request, token, zone_id)
            old = cf.get_record(token, zone_id, record_id)
            if old is None:
                return api_error(request, "این رکورد دیگر در کلودفلر نیست؛ فهرست را تازه کنید", 404)
            if managed_row(zone_id, old):  # DDNS would just create it again
                return api_error(request, "این رکورد زیر DDNS است؛ اول آن را از DDNS بردارید", 409)
            cf.delete_record(token, zone_id, record_id)
        except ValueError as e:
            return api_error(request, e)
        except Exception as e:
            return api_error(request, e, 502)
    keep = {k: old[k] for k in ("type", "name", "content", "priority", "data", "ttl", "proxied", "comment")
            if old.get(k) not in (None, "")}
    db.add_event("dns_delete", f"{old['name']} ({old['type']})", record_value(old), None,
                 f"دستی، توسط {user(request)} · " + json.dumps(keep, ensure_ascii=False), zone=zone_name)
    return {"ok": True}


# ---- SSL certificates (Let's Encrypt, DNS-01) ------------------------------

CERT_STATUS = {"ok": ("معتبر", "idle"), "issuing": ("در حال گرفتن…", "ring"), "error": ("خطا", "talk"),
               "pending": ("در انتظار", "ring")}


def queue_cert(cid: int, by: str) -> None:
    """Marks the order as running at once, so the page follows it even while another order holds the lock."""
    with db.conn() as c:
        c.execute("UPDATE certificates SET status='issuing', log='در صف' WHERE id=?", (cid,))
    acme_le.start(cid, by)


def cert_row(request: Request, cid: int):
    with db.conn() as c:
        row = c.execute("SELECT * FROM certificates WHERE id=?", (cid,)).fetchone()
    if not row or not sees(request, row["zones"]):
        raise HTTPException(404)
    return row


@app.get("/certs", response_class=HTMLResponse)
def certs_page(request: Request):
    user(request)
    with db.conn() as c:
        accs = c.execute("SELECT id, name FROM accounts ORDER BY id").fetchall()
        rows = c.execute("""SELECT c.*, a.name AS account_name FROM certificates c
                            LEFT JOIN accounts a ON a.id=c.account_id ORDER BY c.id DESC""").fetchall()
    items = [dict(r, domain_list=json.loads(r["domains"]), days=acme_le.days_left(r),
                  folder=str(acme_le.cert_dir(r)).replace(str(db.DATA_DIR), "data", 1)) for r in rows
             if sees(request, r["zones"])]
    s = db.get_settings()
    if scope(request) is not None:
        s["acme_email"] = ""  # shared by the whole panel, not this user's to see or change
    return page(request, "certs.html", active="certs", accounts=accs, certs=items, s=s,
                key_types=acme_le.KEY_TYPES, CERT_STATUS=CERT_STATUS,
                busy=any(r["status"] == "issuing" for r in rows))


@app.get("/api/certs/{cid}")
def cert_status(request: Request, cid: int):
    user(request)
    r = cert_row(request, cid)
    return {"status": r["status"], "log": i18n.tr_log(r["log"], lang_of(request)),
            "error": i18n.tr(r["last_error"], lang_of(request))}


@app.post("/certs")
def add_cert(request: Request, account_id: int = Form(...), domains: str = Form(...), key_type: str = Form("rsa2048"),
             env: str = Form("production"), auto_renew: str = Form(""), acme_email: str = Form(""),
             csrf_token: str = Form("")):
    u = user(request)
    check_csrf(request, csrf_token)
    try:
        names = acme_le.clean_domains(domains)
    except ValueError as e:
        flash(request, str(e), "err")
        return back("/certs")
    if key_type not in acme_le.KEY_TYPES or env not in acme_le.DIRECTORIES:
        raise HTTPException(400)
    email = acme_email.strip()
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        flash(request, "ایمیل درست نیست", "err")
        return back("/certs")
    token = account_token(account_id)  # 404 when the token is gone
    zones = None  # filled in by the order itself
    if scope(request) is None:
        db.set_settings({"acme_email": email})
    else:
        try:
            all_zones = cf.list_zones(token)
        except Exception as e:
            flash(request, f"خطا: {e}", "err")
            return back("/certs")
        bad = [n for n in names if not sees(request, (acme_le.zone_for(n, all_zones) or {}).get("name"))]
        if bad:
            flash(request, f"این دامنه‌ها در دسترس شما نیست: {', '.join(bad)}", "err")
            return back("/certs")
        zones = acme_le.zones_of(names, all_zones)
    with db.conn() as c:
        cur = c.execute("""INSERT INTO certificates(account_id, domains, key_type, env, auto_renew, created_at, zones)
                           VALUES (?,?,?,?,?,?,?)""", (account_id, json.dumps(names), key_type, env,
                                                     1 if auto_renew else 0, db.now(), zones))
        cid = cur.lastrowid
    queue_cert(cid, u)
    flash(request, "درخواست فرستاده شد؛ معمولاً یکی دو دقیقه طول می‌کشد")
    return back(f"/certs#c{cid}")


@app.post("/certs/{cid}/renew")
def renew_cert(request: Request, cid: int, csrf_token: str = Form("")):
    u = user(request)
    check_csrf(request, csrf_token)
    if cert_row(request, cid)["status"] != "issuing":
        queue_cert(cid, u)
    flash(request, "گرفتن دوبارهٔ گواهی شروع شد")
    return back(f"/certs#c{cid}")


@app.post("/certs/{cid}/toggle")
def toggle_cert(request: Request, cid: int, csrf_token: str = Form("")):
    user(request)
    check_csrf(request, csrf_token)
    cert_row(request, cid)
    with db.conn() as c:
        c.execute("UPDATE certificates SET auto_renew=1-auto_renew WHERE id=?", (cid,))
    return back(f"/certs#c{cid}")


@app.post("/certs/{cid}/delete")
def delete_cert(request: Request, cid: int, csrf_token: str = Form("")):
    u = user(request)
    check_csrf(request, csrf_token)
    r = cert_row(request, cid)
    if r["status"] == "issuing":
        flash(request, "این گواهی در حال گرفتن است؛ کمی بعد حذف کنید", "err")
        return back("/certs")
    acme_le.remove_files(r)
    with db.conn() as c:
        c.execute("DELETE FROM certificates WHERE id=?", (cid,))
    db.add_event("cert_delete", ", ".join(json.loads(r["domains"])), r["not_after"] and r["not_after"][:10], None,
                 f"توسط {u} (گواهی باطل نشد، فقط از پنل و پوشهٔ certs پاک شد)", zone=r["zones"])
    flash(request, "گواهی از پنل حذف شد")
    return back("/certs")


def _download(r, data: bytes | str, ext: str, mime: str) -> Response:
    name = acme_le.folder_name(json.loads(r["domains"]))
    return Response(data, media_type=mime, headers={
        "Content-Disposition": f'attachment; filename="{name}{ext}"', "Cache-Control": "no-store"})


CERT_FILES = {"fullchain": ("-fullchain.pem",), "cert": ("-cert.pem",), "chain": ("-chain.pem",),
              "key": ("-privkey.pem",), "zip": (".zip",)}


@app.get("/certs/{cid}/file/{kind}")
def cert_file(request: Request, cid: int, kind: str):
    user(request, "operator" if kind in ("key", "zip") else "viewer")  # these two hold the private key
    r = cert_row(request, cid)
    if kind not in CERT_FILES or not r["cert_pem"]:
        raise HTTPException(404)
    if kind == "zip":
        return _download(r, acme_le.zip_bundle(r), ".zip", "application/zip")
    leaf, chain = acme_le.split_chain(r["cert_pem"])
    text = {"fullchain": r["cert_pem"], "cert": leaf, "chain": chain, "key": db.decrypt(r["key_enc"] or "")}[kind]
    return _download(r, text, CERT_FILES[kind][0], "application/x-pem-file")


@app.post("/certs/{cid}/pfx")
def cert_pfx(request: Request, cid: int, password: str = Form(...), legacy: str = Form(""),
             csrf_token: str = Form("")):
    user(request)
    check_csrf(request, csrf_token)
    r = cert_row(request, cid)
    if not r["cert_pem"]:
        raise HTTPException(404)
    if len(password) < 4:
        raise HTTPException(400, i18n.tr("رمز PFX حداقل ۴ حرف", lang_of(request)))
    return _download(r, acme_le.pfx(r, password, bool(legacy)), ".pfx", "application/x-pkcs12")


@app.post("/settings/certs")
def save_cert_settings(request: Request, renew_days: int = Form(30), notify_cert: str = Form(""),
                       csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    db.set_settings({"renew_days": max(7, min(renew_days, 60)), "notify_cert": "1" if notify_cert else "0"})
    acme_le._wake.set()
    flash(request, "تنظیمات تمدید ذخیره شد")
    return back("/certs")


# ---- records -------------------------------------------------------------

@app.get("/records", response_class=HTMLResponse)
def records(request: Request):
    user(request)
    with db.conn() as c:
        accs = c.execute("SELECT id, name FROM accounts ORDER BY id").fetchall()
    return page(request, "records.html", active="records", recs=load_records(request), accounts=accs, s=db.get_settings())


@app.post("/records")
def add_record(request: Request, account_id: int = Form(...), zone: str = Form(...), name: str = Form("@"),
               type_a: str = Form(""), type_aaaa: str = Form(""), proxied: str = Form(""), ttl: int = Form(1),
               create_missing: str = Form(""), csrf_token: str = Form("")):
    user(request)
    check_csrf(request, csrf_token)
    try:
        zone_id, zone_name = zone.split("|", 1)
    except ValueError:
        flash(request, "زون را انتخاب کنید", "err")
        return back("/records")
    if scope(request) is not None:  # never trust the zone name in the form
        try:
            zone_name = find_zone(request, account_token(account_id), zone_id)
        except Exception as e:
            flash(request, f"خطا: {e}", "err")
            return back("/records")
    types = [t for t, on in (("A", type_a), ("AAAA", type_aaaa)) if on]
    if not types:
        flash(request, "حداقل یکی از A یا AAAA را انتخاب کنید", "err")
        return back("/records")
    full = sync.fqdn(name, zone_name)
    if not all(p and len(p) <= 63 for p in full.split(".")) or any(ch.isspace() for ch in full):
        flash(request, "نام رکورد درست نیست", "err")
        return back("/records")
    ttl = 1 if ttl < 60 else min(ttl, 86400)
    added = []
    with db.conn() as c:
        for t in types:
            cur = c.execute("""INSERT OR IGNORE INTO records(account_id, zone_id, zone_name, name, type, proxied, ttl,
                               create_missing, created_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                            (account_id, zone_id, zone_name, full, t, 1 if proxied else 0, ttl,
                             1 if create_missing else 0, db.now()))
            if cur.rowcount:
                added.append(cur.lastrowid)
    if not added:
        flash(request, "این رکورد قبلاً اضافه شده است", "err")
        return back("/records")
    for rid in added:
        sync.run_once(only_record=rid, force=True)
    flash(request, f"{full} اضافه و همگام شد")
    return back("/records")


@app.post("/records/import")
def import_records(request: Request, account_id: int = Form(...), zone: str = Form(...),
                   pick: list[str] = Form([]), csrf_token: str = Form("")):
    """Put existing Cloudflare records under DDNS. pick = "id|type|name|proxied|ttl"."""
    user(request)
    check_csrf(request, csrf_token)
    try:
        zone_id, zone_name = zone.split("|", 1)
    except ValueError:
        flash(request, "زون را انتخاب کنید", "err")
        return back("/records")
    if scope(request) is not None:  # never trust the zone name in the form
        try:
            zone_name = find_zone(request, account_token(account_id), zone_id)
        except Exception as e:
            flash(request, f"خطا: {e}", "err")
            return back("/records")
    added = []
    with db.conn() as c:
        for p in pick:
            try:
                cf_id, rtype, name, proxied, ttl = p.split("|")
            except ValueError:
                continue
            if rtype not in ("A", "AAAA") or not (name == zone_name or name.endswith("." + zone_name)):
                continue
            cur = c.execute("""INSERT OR IGNORE INTO records(account_id, zone_id, zone_name, name, type, proxied, ttl,
                               create_missing, cf_record_id, created_at) VALUES (?,?,?,?,?,?,?,1,?,?)""",
                            (account_id, zone_id, zone_name, name, rtype, 1 if proxied == "1" else 0,
                             int(ttl) if ttl.isdigit() else 1, cf_id, db.now()))
            if cur.rowcount:
                added.append(cur.lastrowid)
    if not added:
        flash(request, "رکوردی انتخاب نشد یا همه قبلاً در DDNS بودند", "err")
        return back("/records")
    for rid in added:
        sync.run_once(only_record=rid, force=True)
    flash(request, f"{len(added)} رکورد به DDNS اضافه و همگام شد")
    return back("/records")


@app.post("/records/{rid}/toggle")
def toggle_record(request: Request, rid: int, field: str = Form(...), csrf_token: str = Form("")):
    user(request)
    check_csrf(request, csrf_token)
    if field not in ("enabled", "proxied"):
        raise HTTPException(400)
    own_record(request, rid)
    with db.conn() as c:
        c.execute(f"UPDATE records SET {field} = 1 - {field}, verified_at = NULL WHERE id=?", (rid,))
    if field == "proxied":
        sync.run_once(only_record=rid, force=True)
    return back("/records")


@app.post("/records/{rid}/delete")
def delete_record(request: Request, rid: int, csrf_token: str = Form("")):
    user(request)
    check_csrf(request, csrf_token)
    own_record(request, rid)
    with db.conn() as c:
        c.execute("DELETE FROM records WHERE id=?", (rid,))
    flash(request, "رکورد از پنل حذف شد (رکورد کلودفلر دست نخورد)")
    return back("/records")


# ---- history -------------------------------------------------------------

KINDS = {"ip_change": ("تغییر IP سرور", "hold"), "updated": ("رکورد به‌روز شد", "idle"),
         "created": ("رکورد ساخته شد", "idle"), "dns_create": ("افزودن دستی", "hold"),
         "dns_update": ("ویرایش دستی", "hold"), "dns_delete": ("حذف دستی", "ring"), "cert_issued": ("گواهی SSL", "idle"), "cert_error": ("خطای گواهی", "talk"),
         "cert_delete": ("حذف گواهی", "ring"), "user": ("کاربران", "hold"), "error": ("خطا", "talk"), "login": ("سیستم", "off")}


@app.get("/history", response_class=HTMLResponse)
def history(request: Request, kind: str = ""):
    user(request)
    rows = load_events(request, (kind,) if kind in KINDS else tuple(KINDS), 300)
    return page(request, "history.html", active="history", rows=rows, kinds=KINDS, kind=kind)


# ---- settings ------------------------------------------------------------

@app.get("/settings", response_class=HTMLResponse)
def settings(request: Request):
    user(request, "viewer")
    return page(request, "settings.html", active="settings", s=db.get_settings())


@app.post("/settings")
def save_settings(request: Request, interval: int = Form(300), verify_interval: int = Form(3600),
                  server_name: str = Form(""), lang: str = Form(""), ipv4_enabled: str = Form(""), ipv6_enabled: str = Form(""),
                  telegram_token: str = Form(""), telegram_chat: str = Form(""), notify_change: str = Form(""),
                  notify_error: str = Form(""), csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    vals = {"interval": max(60, min(interval, 86400)), "verify_interval": max(300, min(verify_interval, 86400 * 7)),
            "server_name": server_name.strip()[:60], "ipv4_enabled": "1" if ipv4_enabled else "0",
            "ipv6_enabled": "1" if ipv6_enabled else "0", "telegram_chat": telegram_chat.strip(),
            "notify_change": "1" if notify_change else "0", "notify_error": "1" if notify_error else "0"}
    if lang in i18n.LANGS:
        vals["lang"] = lang
    if telegram_token.strip() == "-":
        vals["telegram_token"] = ""
    elif telegram_token.strip():
        vals["telegram_token"] = db.encrypt(telegram_token.strip())
    db.set_settings(vals)
    sync.wake()
    flash(request, "تنظیمات ذخیره شد")
    return back("/settings")


@app.post("/settings/telegram-test")
def telegram_test(request: Request, csrf_token: str = Form("")):
    user(request, "admin")
    check_csrf(request, csrf_token)
    err = sync.telegram("✅ Mahan DDNS — " + i18n.tr("پیام آزمایشی", db.get_setting("lang")))
    flash(request, f"ارسال نشد: {err}" if err else "پیام آزمایشی فرستاده شد", "err" if err else "ok")
    return back("/settings")


@app.post("/settings/password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...), new2: str = Form(...),
                    csrf_token: str = Form("")):
    u = user(request, "viewer")
    check_csrf(request, csrf_token)
    with db.conn() as c:
        row = c.execute("SELECT password FROM users WHERE username=?", (u,)).fetchone()
        if not row or not db.check_password(current, row["password"]):
            flash(request, "رمز فعلی اشتباه است", "err")
        elif len(new) < 8 or new != new2:
            flash(request, "رمز جدید باید حداقل ۸ حرف و هر دو بار یکسان باشد", "err")
        else:
            c.execute("UPDATE users SET password=?, session_no=session_no+1 WHERE username=?", (db.hash_password(new), u))
            # other browsers of this user are signed out, this one stays
            request.session["no"] = c.execute("SELECT session_no FROM users WHERE username=?", (u,)).fetchone()[0]
            flash(request, "رمز عوض شد")
    return back("/settings")


# ---- users ---------------------------------------------------------------

@app.get("/users", response_class=HTMLResponse)
def users_page(request: Request):
    user(request, "admin")
    with db.conn() as c:
        rows = c.execute("SELECT id, username, role, enabled, created_at, last_login, zones FROM users "
                         "ORDER BY username COLLATE NOCASE").fetchall()
        accs = [r["id"] for r in c.execute("SELECT id FROM accounts ORDER BY id")]
        known = {r[0].lower() for r in c.execute("SELECT DISTINCT zone_name FROM records")}
    for r in rows:  # still offered when Cloudflare does not answer
        known |= set((r["zones"] or "").split())
    return page(request, "users.html", active="users", rows=rows, account_ids=accs, known_zones=sorted(known))


def picked_zones(role: str, limit: str, zones: list[str]) -> str | None:
    """What the form asks for: None = all domains. Raises ValueError with a message for the user."""
    if role == "admin" or not limit:
        return None
    names = sorted({z.strip().lower() for z in zones if z.strip()})
    if not names:
        raise ValueError("حداقل یک دامنه انتخاب کنید")
    if any(len(n) > 253 or re.search(r"[\s<>\"'|/]", n) for n in names):
        raise ValueError("نام دامنه درست نیست")
    return " ".join(names)


def zones_text(zones: str | None) -> str:
    return "همهٔ دامنه‌ها" if zones is None else ", ".join(zones.split())


@app.post("/users")
def add_user(request: Request, username: str = Form(...), password: str = Form(...), password2: str = Form(...),
             role: str = Form(...), limit: str = Form(""), zones: list[str] = Form([]), csrf_token: str = Form("")):
    me = user(request, "admin")
    check_csrf(request, csrf_token)
    username = username.strip()
    if role not in ROLES:
        raise HTTPException(400)
    try:
        allowed = picked_zones(role, limit, zones)
    except ValueError as e:
        flash(request, str(e), "err")
        return back("/users")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{1,39}", username):
        flash(request, "نام کاربری باید ۲ تا ۴۰ حرف انگلیسی، عدد یا . _ - @ باشد", "err")
        return back("/users")
    if len(password) < 8 or password != password2:
        flash(request, "رمز باید حداقل ۸ حرف و هر دو بار یکسان باشد", "err")
        return back("/users")
    with db.conn() as c:
        if c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone():
            flash(request, "این نام کاربری قبلاً ساخته شده است", "err")
            return back("/users")
        # a deleted name may come back: an old browser session of it must not work again
        no = secrets.randbelow(2**31) + 1
        c.execute("INSERT INTO users(username, password, created_at, role, session_no, zones) VALUES (?,?,?,?,?,?)",
                  (username, db.hash_password(password), db.now(), role, no, allowed))
    db.add_event("user", username, None, None, f"کاربر ساخته شد: {ROLES[role]} · دامنه‌ها: {zones_text(allowed)} · توسط {me}")
    flash(request, f"کاربر {username} ساخته شد")
    return back("/users")


def other_user(c, uid: int, me: str):
    """The user an admin acts on. Never themself: so one working admin always remains, the one who is signed in."""
    row = c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not row:
        raise HTTPException(404)
    return None if row["username"] == me else row


SELF = "حساب خودتان را از اینجا نمی‌شود تغییر داد"


@app.post("/users/{uid}/edit")
def edit_user(request: Request, uid: int, role: str = Form(...), enabled: str = Form(""), password: str = Form(""),
              password2: str = Form(""), limit: str = Form(""), zones: list[str] = Form([]), csrf_token: str = Form("")):
    me = user(request, "admin")
    check_csrf(request, csrf_token)
    if role not in ROLES:
        raise HTTPException(400)
    try:
        allowed = picked_zones(role, limit, zones)
    except ValueError as e:
        flash(request, str(e), "err")
        return back("/users")
    if password and (len(password) < 8 or password != password2):
        flash(request, "رمز باید حداقل ۸ حرف و هر دو بار یکسان باشد", "err")
        return back("/users")
    on = 1 if enabled else 0
    with db.conn() as c:
        row = other_user(c, uid, me)
        if row:
            c.execute("UPDATE users SET role=?, enabled=?, zones=? WHERE id=?", (role, on, allowed, uid))
            if password:
                c.execute("UPDATE users SET password=? WHERE id=?", (db.hash_password(password), uid))
            if password or not on:  # sign the user out everywhere
                c.execute("UPDATE users SET session_no=session_no+1 WHERE id=?", (uid,))
    if not row:
        flash(request, SELF, "err")
        return back("/users")
    diff = []
    if role != row["role"]:
        diff.append(f"سطح دسترسی: {ROLES.get(row['role'], row['role'])} → {ROLES[role]}")
    if allowed != row["zones"]:
        diff.append(f"دامنه‌ها: {zones_text(row['zones'])} → {zones_text(allowed)}")
    if on != row["enabled"]:
        diff.append("فعال شد" if on else "غیرفعال شد")
    if password:
        diff.append("رمز عوض شد")
    if diff:
        db.add_event("user", row["username"], None, None, " · ".join(diff + [f"توسط {me}"]))
    flash(request, f"کاربر {row['username']} ذخیره شد")
    return back("/users")


@app.post("/users/{uid}/delete")
def delete_user(request: Request, uid: int, csrf_token: str = Form("")):
    me = user(request, "admin")
    check_csrf(request, csrf_token)
    with db.conn() as c:
        row = other_user(c, uid, me)
        if row:
            c.execute("DELETE FROM users WHERE id=?", (uid,))
    if not row:
        flash(request, SELF, "err")
        return back("/users")
    db.add_event("user", row["username"], None, None, f"کاربر حذف شد · توسط {me}")
    flash(request, f"کاربر {row['username']} حذف شد")
    return back("/users")


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(BASE / "static" / "favicon.ico", media_type="image/x-icon")


@app.get("/healthz")
def healthz():
    s = db.get_settings()
    return {"ok": True, "version": VERSION, "last_check": s.get("last_check")}
