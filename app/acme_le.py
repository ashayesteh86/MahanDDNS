"""Let's Encrypt certificates through the DNS-01 challenge: the proof is a TXT record made on Cloudflare,
so no port has to be open and wildcard names work."""
from __future__ import annotations

import io
import json
import logging
import os
import re
import threading
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import josepy as jose
from acme import challenges, client, crypto_util, messages
from acme import errors as acme_errors
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from . import cloudflare as cf
from . import db, i18n

log = logging.getLogger("ddns.acme")

DIRECTORIES = {
    "production": os.environ.get("ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory"),
    "staging": os.environ.get("ACME_DIRECTORY_STAGING", "https://acme-staging-v02.api.letsencrypt.org/directory"),
}
KEY_TYPES = {"rsa2048": "RSA 2048", "rsa4096": "RSA 4096", "ec256": "ECDSA P-256", "ec384": "ECDSA P-384"}
MARK = "Mahan DDNS ACME"  # comment on our TXT records, so leftovers of a broken run can be found and removed
USER_AGENT = "mahan-ddns-acme"
_DOMAIN = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_issue_lock = threading.Lock()  # one order at a time: they share the account and may share TXT names
_wake = threading.Event()


class IssueError(Exception):
    pass


# ---- helpers ---------------------------------------------------------------

def clean_domains(text: str) -> list[str]:
    """Names from a textarea (lines, commas or spaces). Raises ValueError with a message for the user."""
    out: list[str] = []
    for d in re.split(r"[\s,،]+", text.strip().lower()):
        d = d.strip().rstrip(".")
        if not d:
            continue
        if not _DOMAIN.match(d) or len(d) > 253:
            raise ValueError(f"نام «{d}» درست نیست")
        if d not in out:
            out.append(d)
    if not out:
        raise ValueError("حداقل یک دامنه وارد کنید")
    if len(out) > 100:
        raise ValueError("هر گواهی حداکثر ۱۰۰ نام دارد")
    return out


def zone_for(name: str, zones: list[dict]) -> dict | None:
    base = name[2:] if name.startswith("*.") else name
    best = None
    for z in zones:
        zn = z["name"].lower()
        if (base == zn or base.endswith("." + zn)) and (best is None or len(zn) > len(best["name"])):
            best = z
    return best


def zones_of(domains: list[str], zones: list[dict]) -> str:
    """The zones a certificate touches, joined by spaces. Every domain must have a zone."""
    return " ".join(sorted({zone_for(d, zones)["name"].lower() for d in domains}))


def new_key(key_type: str) -> bytes:
    if key_type.startswith("ec"):
        key = ec.generate_private_key(ec.SECP384R1() if key_type == "ec384" else ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=4096 if key_type == "rsa4096" else 2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def cert_info(fullchain: str) -> dict:
    certs = x509.load_pem_x509_certificates(fullchain.encode())
    leaf = certs[0]
    issuer = leaf.issuer.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
    cn = leaf.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return {"not_before": leaf.not_valid_before_utc.replace(microsecond=0).isoformat(),
            "not_after": leaf.not_valid_after_utc.replace(microsecond=0).isoformat(),
            "issuer": " ".join(a.value for a in issuer + cn), "serial": format(leaf.serial_number, "x")}


def split_chain(fullchain: str) -> tuple[str, str]:
    """(leaf certificate, intermediate chain) as PEM text."""
    certs = x509.load_pem_x509_certificates(fullchain.encode())
    pem = [c.public_bytes(serialization.Encoding.PEM).decode() for c in certs]
    return pem[0], "".join(pem[1:])


def folder_name(domains: list[str]) -> str:
    return domains[0].replace("*.", "_wildcard.")


def cert_dir(row) -> Path:
    return db.DATA_DIR / "certs" / f"{row['id']}-{folder_name(json.loads(row['domains']))}"


def write_files(row) -> None:
    """Plain files for other services on this server (mount ~/mahan-ddns/data/certs read-only)."""
    d = cert_dir(row)
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    leaf, chain = split_chain(row["cert_pem"])
    files = {"fullchain.pem": row["cert_pem"], "cert.pem": leaf, "chain.pem": chain,
             "privkey.pem": db.decrypt(row["key_enc"])}
    for name, text in files.items():
        p = d / name
        tmp = d / (name + ".tmp")
        tmp.write_text(text)
        tmp.chmod(0o600)
        tmp.replace(p)


def remove_files(row) -> None:
    d = cert_dir(row)
    if d.exists():
        for p in d.iterdir():
            p.unlink()
        d.rmdir()


def zip_bundle(row) -> bytes:
    leaf, chain = split_chain(row["cert_pem"])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("fullchain.pem", row["cert_pem"])
        z.writestr("cert.pem", leaf)
        z.writestr("chain.pem", chain)
        z.writestr("privkey.pem", db.decrypt(row["key_enc"]))
    return buf.getvalue()


def pfx(row, password: str, legacy: bool) -> bytes:
    """PKCS#12 for Windows/IIS. AES-256 suits Windows Server 2019 / Windows 10 1709 and later;
    legacy (3DES + SHA1) is for Windows Server 2016 and older, which cannot open the AES kind."""
    key = serialization.load_pem_private_key(db.decrypt(row["key_enc"]).encode(), None)
    certs = x509.load_pem_x509_certificates(row["cert_pem"].encode())
    pw = password.encode()
    if legacy:
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(50000)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(pw))
    else:
        enc = serialization.BestAvailableEncryption(pw)
    name = json.loads(row["domains"])[0].encode()
    return pkcs12.serialize_key_and_certificates(name, key, certs[0], certs[1:] or None, enc)


def days_left(row) -> int | None:
    if not row["not_after"]:
        return None
    return int((datetime.fromisoformat(row["not_after"]) - datetime.now(timezone.utc)).total_seconds() // 86400)


# ---- ACME ------------------------------------------------------------------

def _account(env: str) -> tuple[client.ClientV2, jose.JWKRSA]:
    s = db.get_settings()
    key_enc = s.get(f"acme_key_{env}") or ""
    jwk = jose.JWKRSA.json_loads(db.decrypt(key_enc)) if key_enc else None
    if jwk is None:
        jwk = jose.JWKRSA(key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
        db.set_settings({f"acme_key_{env}": db.encrypt(jwk.json_dumps()), f"acme_uri_{env}": ""})
        s[f"acme_uri_{env}"] = ""
    net = client.ClientNetwork(jwk, user_agent=USER_AGENT, timeout=30)
    acme = client.ClientV2(client.ClientV2.get_directory(DIRECTORIES[env], net), net)
    uri = s.get(f"acme_uri_{env}") or ""
    if uri:
        net.account = messages.RegistrationResource(uri=uri, body=messages.Registration())
    else:
        reg = messages.NewRegistration.from_data(email=s.get("acme_email") or None, terms_of_service_agreed=True)
        try:
            regr = acme.new_account(reg)
        except acme_errors.ConflictError as e:  # this key already has an account
            regr = acme.query_registration(messages.RegistrationResource(uri=e.location, body=messages.Registration()))
            net.account = regr
        db.set_settings({f"acme_uri_{env}": regr.uri})
    return acme, jwk


def _txt_at(ip: str, name: str) -> set[str]:
    import dns.message
    import dns.query
    import dns.rdatatype
    q = dns.message.make_query(name, dns.rdatatype.TXT)
    r = dns.query.udp(q, ip, timeout=4)
    out = set()
    for rrset in r.answer:
        if rrset.rdtype == dns.rdatatype.TXT:
            out |= {b"".join(rd.strings).decode() for rd in rrset}
    return out


def wait_for_txt(want: dict[str, set[str]], nameservers: list[str], say, timeout: int = 150) -> None:
    """Waits until every authoritative Cloudflare server of the zone answers every value. Let's Encrypt asks
    these servers too, so once they answer it will see the records."""
    import dns.resolver
    ips = []
    for ns in nameservers:
        try:
            ips += [a.to_text() for a in dns.resolver.resolve(ns, "A", lifetime=5)]
        except Exception:
            pass
    if not ips:
        say("سرورهای DNS زون پیدا نشد؛ ۳۰ ثانیه صبر می‌کنم")
        time.sleep(30)
        return
    end = time.monotonic() + timeout
    while True:
        missing = []
        for ip in ips:
            for name, values in want.items():
                try:
                    if not values <= _txt_at(ip, name):
                        missing.append(name)
                except Exception:
                    missing.append(name)
        if not missing:
            say("رکوردها روی همهٔ سرورهای DNS کلودفلر دیده شد")
            time.sleep(5)
            return
        if time.monotonic() > end:
            say("هنوز همه‌جا دیده نمی‌شود؛ با این حال ادامه می‌دهم")
            return
        time.sleep(5)


def _acme_message(e: Exception) -> str:
    if isinstance(e, acme_errors.ValidationError):
        parts = []
        for authzr in e.failed_authzrs:
            for ch in authzr.body.challenges:
                if ch.error:
                    parts.append(f"{authzr.body.identifier.value}: {ch.error.detail or ch.error.typ}")
        return "تأیید نشد — " + "; ".join(parts) if parts else "تأیید نشد"
    if isinstance(e, messages.Error):
        return f"Let's Encrypt: {e.detail or e.typ}"
    if isinstance(e, acme_errors.TimeoutError):
        return "Let's Encrypt دیر جواب داد؛ دوباره امتحان کنید"
    return str(e)


def issue(cert_id: int, by: str = "خودکار") -> bool:
    """Gets (or renews) one certificate. Progress goes to the row's log column for the page to show."""
    with _issue_lock:
        with db.conn() as c:
            row = c.execute("""SELECT c.*, a.token_enc FROM certificates c LEFT JOIN accounts a ON a.id=c.account_id
                               WHERE c.id=?""", (cert_id,)).fetchone()
        if not row:
            return False
        lines: list[str] = []

        def say(msg: str) -> None:
            lines.append(datetime.now().strftime("%H:%M:%S ") + msg)
            with db.conn() as c:
                c.execute("UPDATE certificates SET log=? WHERE id=?", ("\n".join(lines), cert_id))
            log.info("cert %s: %s", cert_id, msg)

        with db.conn() as c:
            c.execute("UPDATE certificates SET status='issuing', last_attempt=?, last_error=NULL, log='' WHERE id=?",
                      (db.now(), cert_id))
        domains = json.loads(row["domains"])
        label = ", ".join(domains)
        renewal = bool(row["cert_pem"])
        zone_names = row["zones"]
        created: list[tuple[str, str]] = []
        token = db.decrypt(row["token_enc"]) if row["token_enc"] else ""
        try:
            if not token:
                raise IssueError("توکن کلودفلر این گواهی حذف شده؛ گواهی را با توکن دیگری بسازید")
            say("خواندن زون‌های کلودفلر")
            zones = cf.list_zones(token)
            for d in domains:
                if not zone_for(d, zones):
                    raise IssueError(f"«{d}» در هیچ‌کدام از زون‌های این توکن نیست")
            zone_names = zones_of(domains, zones)
            with db.conn() as c:
                c.execute("UPDATE certificates SET zones=? WHERE id=?", (zone_names, cert_id))
            env = row["env"]
            say("اتصال به Let's Encrypt (آزمایشی)" if env == "staging" else "اتصال به Let's Encrypt")
            acme, jwk = _account(env)
            key_pem = new_key(row["key_type"])
            order = acme.new_order(crypto_util.make_csr(key_pem, domains))
            todo = []
            want: dict[str, dict[str, set[str]]] = {}  # zone id -> TXT name -> values
            for authz in order.authorizations:
                if authz.body.status == messages.STATUS_VALID:
                    continue  # proven recently, Let's Encrypt remembers it for a while
                ident = authz.body.identifier.value
                chall = next((ch for ch in authz.body.challenges if isinstance(ch.chall, challenges.DNS01)), None)
                if chall is None:
                    raise IssueError(f"Let's Encrypt برای {ident} آزمون DNS نداد")
                zone = zone_for(ident, zones)
                name = chall.chall.validation_domain_name(ident)
                todo.append((chall, name, chall.chall.validation(jwk), zone))
                want.setdefault(zone["id"], {}).setdefault(name, set()).add(chall.chall.validation(jwk))
            if todo:
                for zone_id, names in want.items():
                    for name in names:
                        for old in cf.find_records(token, zone_id, name, "TXT"):
                            if (old.get("comment") or "") == MARK:
                                cf.delete_record(token, zone_id, old["id"])
                for chall, name, value, zone in todo:
                    rec = cf.create_raw(token, zone["id"], {"type": "TXT", "name": name, "content": value,
                                                            "ttl": 60, "comment": MARK})
                    created.append((zone["id"], rec["id"]))
                say(f"{len(todo)} رکورد TXT ساخته شد: " + ", ".join(sorted({t[1] for t in todo})))
                for zone in {t[3]["id"]: t[3] for t in todo}.values():
                    wait_for_txt(want[zone["id"]], zone.get("name_servers") or [], say)
                for chall, *_ in todo:
                    acme.answer_challenge(chall, chall.chall.response(jwk))
                say("Let's Encrypt در حال بررسی رکوردهاست")
            else:
                say("مالکیت دامنه‌ها از قبل تأیید شده است")
            order = acme.poll_and_finalize(order, deadline=datetime.now() + timedelta(seconds=180))
            fullchain = order.fullchain_pem
            info = cert_info(fullchain)
            with db.conn() as c:
                c.execute("""UPDATE certificates SET status='ok', cert_pem=?, key_enc=?, issuer=?, serial=?,
                             not_before=?, not_after=?, issued_at=?, last_error=NULL WHERE id=?""",
                          (fullchain, db.encrypt(key_pem.decode()), info["issuer"], info["serial"],
                           info["not_before"], info["not_after"], db.now(), cert_id))
                fresh = c.execute("SELECT * FROM certificates WHERE id=?", (cert_id,)).fetchone()
            write_files(fresh)
            say("گواهی گرفته شد؛ اعتبار تا " + info["not_after"][:10])
            db.add_event("cert_issued", label, None, info["not_after"][:10],
                         (f"تمدید، توسط {by}" if renewal else f"صدور، توسط {by}")
                         + (" · آزمایشی" if env == "staging" else ""), zone=zone_names)
            _notify("🔒", "گواهی تمدید شد" if renewal else "گواهی صادر شد", label, f"تا {info['not_after'][:10]}")
            return True
        except Exception as e:
            msg = (_acme_message(e) if not isinstance(e, IssueError) else str(e))[:500]
            log.warning("cert %s failed: %s", cert_id, msg)
            say("خطا: " + msg)
            with db.conn() as c:
                c.execute("UPDATE certificates SET status='error', last_error=? WHERE id=?", (msg, cert_id))
            db.add_event("cert_error", label, None, None, msg, zone=zone_names)
            _notify("⚠️", "گرفتن گواهی نشد", label, msg)
            return False
        finally:
            for zone_id, rec_id in created:
                try:
                    cf.delete_record(token, zone_id, rec_id)
                except Exception as e:
                    log.warning("could not remove TXT %s: %s", rec_id, e)
            if created:
                say("رکوردهای TXT موقت پاک شد")


def _notify(icon: str, title: str, label: str, detail: str) -> None:
    from . import sync
    s = db.get_settings()
    if s.get("notify_cert") == "1":
        host = s.get("server_name") or "server"
        lang = s.get("lang") or "fa"
        sync.telegram(f"{icon} Mahan DDNS — {host} — {i18n.tr(title, lang)}\n{label}\n{i18n.tr(detail, lang)}")


def start(cert_id: int, by: str) -> None:
    threading.Thread(target=issue, args=(cert_id, by), daemon=True, name=f"cert-{cert_id}").start()


def due() -> list[int]:
    """Certificates to renew now: near expiry, auto-renew on, and not tried in the last 6 hours."""
    days = int(db.get_setting("renew_days") or 30)
    out = []
    with db.conn() as c:
        rows = c.execute("SELECT * FROM certificates WHERE auto_renew=1 AND cert_pem IS NOT NULL "
                         "AND status != 'issuing'").fetchall()
    for r in rows:
        left = days_left(r)
        tried = r["last_attempt"] and r["status"] == "error" and \
            datetime.now(timezone.utc) - datetime.fromisoformat(r["last_attempt"]) < timedelta(hours=6)
        if left is not None and left < days and not tried:
            out.append(r["id"])
    return out


def renew_loop(stop: threading.Event) -> None:
    with db.conn() as c:  # a restart in the middle of an order leaves it marked as running
        c.execute("UPDATE certificates SET status='error', last_error='کار نیمه‌تمام ماند (راه‌اندازی دوباره)' "
                  "WHERE status='issuing'")
    stop.wait(60)
    while not stop.is_set():
        try:
            for cid in due():
                issue(cid)
        except Exception:
            log.exception("renew check failed")
        _wake.wait(3600)
        _wake.clear()
