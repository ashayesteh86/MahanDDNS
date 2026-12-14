"""Find the server's public IPv4 / IPv6 by asking several outside services.

The first two sources that agree win; if only one answers, its answer is used.
Requests are forced to the right address family so an IPv4-only host never reports an IPv6 and vice versa.
"""
from __future__ import annotations

import ipaddress
import os
from collections import Counter

import httpx

SOURCES = {
    4: [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.co/ip",
    ],
    6: [
        "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        "https://api6.ipify.org",
        "https://ipv6.icanhazip.com",
        "https://ifconfig.co/ip",
    ],
}


def _parse(text: str) -> str:
    text = text.strip()
    for line in text.splitlines():  # cdn-cgi/trace answers key=value lines
        if line.startswith("ip="):
            return line[3:].strip()
    return text.splitlines()[0].strip() if text else ""


def _valid(ip: str, family: int) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == family and a.is_global


def _fetch(url: str, family: int) -> str | None:
    local = "0.0.0.0" if family == 4 else "::"
    transport = httpx.HTTPTransport(local_address=local, retries=0)
    try:
        with httpx.Client(transport=transport, timeout=6, headers={"User-Agent": "mahan-ddns"}) as c:
            r = c.get(url)
            if r.status_code != 200:
                return None
            ip = _parse(r.text)
            return ip if _valid(ip, family) else None
    except httpx.HTTPError:
        return None
    except OSError:
        return None


def detect(family: int) -> str | None:
    override = os.environ.get(f"DDNS_FORCE_IPV{family}")  # for tests / special setups
    if override:
        return override
    votes: Counter[str] = Counter()
    for url in SOURCES[family]:
        ip = _fetch(url, family)
        if ip:
            votes[ip] += 1
            if votes[ip] >= 2:
                return ip
    return votes.most_common(1)[0][0] if votes else None
