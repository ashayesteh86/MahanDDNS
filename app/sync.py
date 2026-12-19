"""The update loop: detect public IPs and bring every enabled Cloudflare record in line."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone

import httpx

from . import cloudflare as cf
from . import db, i18n, ipdetect

log = logging.getLogger("ddns")
_run_lock = threading.Lock()
_wake = threading.Event()


def fqdn(name: str, zone: str) -> str:
    name = name.strip().rstrip(".").lower()
    if name in ("", "@"):
        return zone
    return name if name == zone or name.endswith("." + zone) else f"{name}.{zone}"


def _age(ts: str | None) -> float:
    if not ts:
        return 1e12
    return (datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds()


def telegram(text: str) -> str | None:
    s = db.get_settings()
    token, chat = s.get("telegram_token"), s.get("telegram_chat")
    if not token or not chat:
        return "Telegram is not set"
    try:
        r = httpx.post(f"https://api.telegram.org/bot{db.decrypt(token)}/sendMessage",
                       json={"chat_id": chat, "text": text}, timeout=10)
        if r.status_code != 200:
            return r.json().get("description", f"HTTP {r.status_code}")
    except Exception as e:  # network problems must never stop the loop
        return str(e)
    return None


def sync_record(rec, ip: str, token: str, verify_every: int) -> tuple[str, str | None]:
    """Returns (outcome, previous_ip). outcome: unchanged | updated | created."""
    name = fqdn(rec["name"], rec["zone_name"])
    proxied, ttl = bool(rec["proxied"]), int(rec["ttl"])
    if rec["cf_record_id"] and rec["last_ip"] == ip and _age(rec["verified_at"]) < verify_every:
        return "unchanged", ip

    current = cf.get_record(token, rec["zone_id"], rec["cf_record_id"]) if rec["cf_record_id"] else None
    if current is None:
        current = cf.find_record(token, rec["zone_id"], name, rec["type"])
    if current is None:
        if not rec["create_missing"]:
            raise cf.CloudflareError("رکورد در کلودفلر نیست و ساختن خودکار خاموش است")
        created = cf.create_record(token, rec["zone_id"], name, rec["type"], ip, proxied, ttl)
        _save(rec["id"], created["id"], ip)
        return "created", None
    old = current.get("content")
    if old != ip or bool(current.get("proxied")) != proxied or int(current.get("ttl", 1)) != ttl:
        cf.update_record(token, rec["zone_id"], current["id"], ip, proxied, ttl)
        _save(rec["id"], current["id"], ip)
        return ("updated" if old != ip else "unchanged"), old
    _save(rec["id"], current["id"], ip)
    return "unchanged", old


def _save(rec_id: int, cf_id: str, ip: str) -> None:
    t = db.now()
    with db.conn() as c:
        c.execute("""UPDATE records SET cf_record_id=?, last_ip=?, last_sync=?, verified_at=?, status='ok', last_error=NULL
                     WHERE id=?""", (cf_id, ip, t, t, rec_id))


def run_once(only_record: int | None = None, force: bool = False, zones: set[str] | None = None) -> dict:
    """zones: only records of these zones (None = all)."""
    with _run_lock:
        s = db.get_settings()
        ips: dict[int, str | None] = {4: None, 6: None}
        for fam in (4, 6):
            if s.get(f"ipv{fam}_enabled") == "1":
                ips[fam] = ipdetect.detect(fam)
        old4, old6 = s.get("public_ipv4") or "", s.get("public_ipv6") or ""
        db.set_settings({"public_ipv4": ips[4] or "", "public_ipv6": ips[6] or "", "last_check": db.now(),
                         "last_check_error": "" if (ips[4] or ips[6]) else "هیچ IP عمومی پیدا نشد"})
        for fam, old in ((4, old4), (6, old6)):
            if ips[fam] and old and ips[fam] != old:
                db.add_event("ip_change", f"IPv{fam}", old, ips[fam], "IP عمومی سرور عوض شد")

        verify_every = 0 if force else int(s.get("verify_interval") or 3600)
        with db.conn() as c:
            q = """SELECT r.*, a.token_enc, a.name AS account_name FROM records r JOIN accounts a ON a.id=r.account_id
                   WHERE r.enabled=1"""
            args: tuple = ()
            if only_record:
                q += " AND r.id=?"
                args = (only_record,)
            recs = [r for r in c.execute(q, args) if zones is None or r["zone_name"].lower() in zones]

        changes, errors = [], []
        for rec in recs:
            label = f"{fqdn(rec['name'], rec['zone_name'])} ({rec['type']})"
            ip = ips[4] if rec["type"] == "A" else ips[6]
            if not ip:
                with db.conn() as c:
                    c.execute("UPDATE records SET status='no_ip' WHERE id=?", (rec["id"],))
                continue
            try:
                outcome, old = sync_record(rec, ip, db.decrypt(rec["token_enc"]), verify_every)
                if outcome in ("updated", "created"):
                    db.add_event(outcome, label, old, ip, zone=rec["zone_name"])
                    changes.append(f"{label}: {old or '—'} → {ip}")
            except Exception as e:
                msg = str(e)[:300]
                was_error = rec["status"] == "error"
                with db.conn() as c:
                    c.execute("UPDATE records SET status='error', last_error=?, last_sync=? WHERE id=?",
                              (msg, db.now(), rec["id"]))
                db.add_event("error", label, None, ip, msg, zone=rec["zone_name"])
                if not was_error:  # alert only when a record turns bad, not every cycle
                    errors.append(f"{label}: {i18n.tr(msg, s.get('lang', 'fa'))}")
                log.warning("sync %s failed: %s", label, msg)

        host = s.get("server_name") or "server"
        if changes and s.get("notify_change") == "1":
            telegram("🔄 Mahan DDNS — " + host + "\n" + "\n".join(changes))
        if errors and s.get("notify_error") == "1":
            telegram("⚠️ Mahan DDNS — " + host + "\n" + "\n".join(errors))
        return {"ipv4": ips[4], "ipv6": ips[6], "changes": changes, "errors": errors, "checked": len(recs)}


def wake() -> None:
    _wake.set()


def loop(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            run_once()
        except Exception:
            log.exception("sync cycle failed")
        interval = max(60, int(db.get_setting("interval") or 300))
        _wake.wait(interval)
        _wake.clear()
