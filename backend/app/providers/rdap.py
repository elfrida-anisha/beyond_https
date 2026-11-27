from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import httpx


_COMPOUND_PUBLIC_SUFFIXES = {
    "ac.in", "co.in", "firm.in", "gen.in", "ind.in", "net.in", "org.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "org.nz", "com.sg", "com.my", "com.br", "com.cn", "com.hk",
    "co.jp", "ne.jp", "or.jp", "co.kr", "or.kr", "co.za", "org.za",
    "com.mx", "com.tr", "com.tw", "com.ar", "com.pl", "com.ua", "com.ng",
}
_bootstrap: dict[str, str] | None = None
_bootstrap_expires_at = 0.0


@dataclass(frozen=True)
class DomainAgeFinding:
    status: str
    detail: str | None = None
    age_days: int | None = None


def _registrable_domain(host: str) -> str:
    labels = host.rstrip(".").lower().split(".")
    if len(labels) < 2:
        return host
    two_label_suffix = ".".join(labels[-2:])
    if two_label_suffix in _COMPOUND_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return two_label_suffix


async def _rdap_server(client: httpx.AsyncClient, tld: str) -> str | None:
    global _bootstrap, _bootstrap_expires_at
    now = datetime.now(timezone.utc).timestamp()
    if _bootstrap is None or now >= _bootstrap_expires_at:
        response = await client.get("https://data.iana.org/rdap/dns.json")
        if response.status_code != 200:
            return None
        payload = response.json()
        servers: dict[str, str] = {}
        for service in payload.get("services", []):
            if not isinstance(service, list) or len(service) != 2:
                continue
            tlds, urls = service
            if not isinstance(tlds, list) or not isinstance(urls, list):
                continue
            safe_urls = [url for url in urls if isinstance(url, str) and url.startswith("https://")]
            if safe_urls:
                for suffix in tlds:
                    if isinstance(suffix, str):
                        servers[suffix.lower()] = safe_urls[0]
        _bootstrap = servers
        _bootstrap_expires_at = now + 86400
    return _bootstrap.get(tld.lower())


async def check_domain_age(host: str) -> DomainAgeFinding:
    """Look up public RDAP registration metadata; this never fetches the website."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return DomainAgeFinding(status="not_applicable", detail="IP addresses do not have domain registration dates.")

    domain = _registrable_domain(host)
    tld = domain.rsplit(".", 1)[-1]
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=2.0), follow_redirects=False) as client:
            base = await _rdap_server(client, tld)
            if not base:
                return DomainAgeFinding(status="unavailable", detail="No RDAP server was found for this domain suffix.")
            parts = urlsplit(base)
            if parts.scheme != "https" or not parts.hostname:
                return DomainAgeFinding(status="unavailable", detail="The RDAP bootstrap returned an invalid service URL.")
            query_url = f"{base.rstrip('/')}/domain/{quote(domain, safe='.-')}"
            response = await client.get(query_url)
    except httpx.TimeoutException:
        return DomainAgeFinding(status="unavailable", detail="The RDAP lookup timed out.")
    except (httpx.HTTPError, ValueError):
        return DomainAgeFinding(status="unavailable", detail="The RDAP service could not be reached or returned invalid data.")

    if response.status_code == 404:
        return DomainAgeFinding(status="no_registration_data", detail="The registry returned no registration record for this domain.")
    if response.status_code == 429:
        return DomainAgeFinding(status="rate_limited", detail="The RDAP registry rate limit was reached.")
    if response.status_code != 200:
        return DomainAgeFinding(status="unavailable", detail=f"The RDAP registry returned HTTP {response.status_code}.")
    try:
        events = response.json().get("events", [])
        created = next(
            (item.get("eventDate") for item in events
             if isinstance(item, dict) and str(item.get("eventAction", "")).lower() in {"registration", "registered"}),
            None,
        )
        registered_at = datetime.fromisoformat(created.replace("Z", "+00:00")) if isinstance(created, str) else None
        if registered_at is None:
            return DomainAgeFinding(status="no_registration_date", detail="The registry did not publish a registration date.")
        if registered_at.tzinfo is None:
            registered_at = registered_at.replace(tzinfo=timezone.utc)
        age_days = max(0, (datetime.now(timezone.utc) - registered_at.astimezone(timezone.utc)).days)
    except (AttributeError, TypeError, ValueError):
        return DomainAgeFinding(status="unavailable", detail="The registry returned an unreadable registration date.")
    return DomainAgeFinding(
        status="recent" if age_days <= 30 else "checked",
        detail=f"The domain registration is approximately {age_days} days old; age alone does not establish legitimacy.",
        age_days=age_days,
    )
