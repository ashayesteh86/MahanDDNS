"""Minimal Cloudflare API v4 client for DNS records."""
from __future__ import annotations

import httpx

API = "https://api.cloudflare.com/client/v4"


class CloudflareError(Exception):
    pass


def _client(token: str) -> httpx.Client:
    return httpx.Client(base_url=API, timeout=20, headers={"Authorization": f"Bearer {token}"})


def _check(r: httpx.Response) -> dict:
    try:
        body = r.json()
    except ValueError:
        raise CloudflareError(f"HTTP {r.status_code}")
    if not body.get("success"):
        errs = body.get("errors") or []
        msg = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errs) or f"HTTP {r.status_code}"
        raise CloudflareError(msg)
    return body


def verify_token(token: str) -> str:
    """Returns a short status line. Account-owned tokens fail /user/tokens/verify, so fall back to listing zones."""
    with _client(token) as c:
        r = c.get("/user/tokens/verify")
        try:
            body = _check(r)
            return body["result"].get("status", "active")
        except CloudflareError:
            _check(c.get("/zones", params={"per_page": 1}))
            return "active"


def list_zones(token: str) -> list[dict]:
    zones, page = [], 1
    with _client(token) as c:
        while True:
            body = _check(c.get("/zones", params={"per_page": 50, "page": page}))
            zones += [{"id": z["id"], "name": z["name"], "status": z.get("status"),
                       "name_servers": z.get("name_servers") or []} for z in body["result"]]
            info = body.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return zones
            page += 1


def list_records(token: str, zone_id: str) -> list[dict]:
    """All DNS records of a zone (every type), sorted by name."""
    out, page = [], 1
    with _client(token) as c:
        while True:
            body = _check(c.get(f"/zones/{zone_id}/dns_records", params={"per_page": 100, "page": page}))
            out += [{"id": r["id"], "name": r["name"], "type": r["type"], "content": r.get("content", ""),
                     "proxied": bool(r.get("proxied")), "ttl": r.get("ttl", 1), "proxiable": bool(r.get("proxiable")),
                     "priority": r.get("priority"), "data": r.get("data"), "comment": r.get("comment") or "",
                     "modified_on": r.get("modified_on")} for r in body["result"]]
            info = body.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return sorted(out, key=lambda r: (r["name"], r["type"]))
            page += 1


def find_record(token: str, zone_id: str, fqdn: str, rtype: str) -> dict | None:
    with _client(token) as c:
        body = _check(c.get(f"/zones/{zone_id}/dns_records", params={"name": fqdn, "type": rtype}))
        res = body["result"]
        return res[0] if res else None


def find_records(token: str, zone_id: str, fqdn: str, rtype: str) -> list[dict]:
    with _client(token) as c:
        return _check(c.get(f"/zones/{zone_id}/dns_records", params={"name": fqdn, "type": rtype, "per_page": 100}))["result"]


def get_record(token: str, zone_id: str, record_id: str) -> dict | None:
    with _client(token) as c:
        r = c.get(f"/zones/{zone_id}/dns_records/{record_id}")
        if r.status_code == 404:
            return None
        return _check(r)["result"]


def create_record(token: str, zone_id: str, fqdn: str, rtype: str, ip: str, proxied: bool, ttl: int) -> dict:
    data = {"type": rtype, "name": fqdn, "content": ip, "proxied": proxied, "ttl": ttl,
            "comment": "Mahan DDNS"}
    with _client(token) as c:
        return _check(c.post(f"/zones/{zone_id}/dns_records", json=data))["result"]


def create_raw(token: str, zone_id: str, data: dict) -> dict:
    with _client(token) as c:
        return _check(c.post(f"/zones/{zone_id}/dns_records", json=data))["result"]


def patch_raw(token: str, zone_id: str, record_id: str, data: dict) -> dict:
    """PATCH keeps every field that is not sent (tags, settings)."""
    with _client(token) as c:
        return _check(c.patch(f"/zones/{zone_id}/dns_records/{record_id}", json=data))["result"]


def delete_record(token: str, zone_id: str, record_id: str) -> None:
    with _client(token) as c:
        _check(c.delete(f"/zones/{zone_id}/dns_records/{record_id}"))


def update_record(token: str, zone_id: str, record_id: str, ip: str, proxied: bool, ttl: int) -> dict:
    data = {"content": ip, "proxied": proxied, "ttl": ttl}
    with _client(token) as c:
        return _check(c.patch(f"/zones/{zone_id}/dns_records/{record_id}", json=data))["result"]
