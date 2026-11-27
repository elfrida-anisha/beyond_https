from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class SafeBrowsingFinding:
    status: str
    detail: str | None = None
    threat_types: tuple[str, ...] = ()


async def check_url(url: str, api_key: str | None) -> SafeBrowsingFinding:
    """Use Safe Browsing v5 URL search for one user-selected URL."""
    if not api_key:
        return SafeBrowsingFinding(
            status="not_configured",
            detail="Set GOOGLE_SAFE_BROWSING_API_KEY on the backend to enable this lookup.",
        )

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(6.0, connect=2.0)) as client:
            response = await client.get(
                "https://safebrowsing.googleapis.com/v5/urls:search",
                params={"key": api_key, "urls": url},
                headers={"User-Agent": "BeyondHTTPS/0.2.0"},
            )
    except httpx.TimeoutException:
        return SafeBrowsingFinding(status="unavailable", detail="The lookup timed out.")
    except httpx.HTTPError:
        return SafeBrowsingFinding(status="unavailable", detail="The lookup service could not be reached.")

    if response.status_code in (401, 403):
        return SafeBrowsingFinding(
            status="provider_error",
            detail="Google rejected this API request. Check the key, API enablement, and project restrictions.",
        )
    if response.status_code == 429:
        return SafeBrowsingFinding(status="rate_limited", detail="The provider quota or rate limit was reached.")
    if response.status_code != 200:
        return SafeBrowsingFinding(status="unavailable", detail=f"The provider returned HTTP {response.status_code}.")

    try:
        body = response.json()
    except ValueError:
        return SafeBrowsingFinding(status="unavailable", detail="The provider returned an unreadable result.")
    threats = body.get("threats", []) if isinstance(body, dict) else []
    if not isinstance(threats, list) or not threats:
        return SafeBrowsingFinding(status="no_match", detail="No threat match was returned for this URL.")

    threat_types = tuple(sorted({
        str(threat_type)
        for threat in threats if isinstance(threat, dict)
        for threat_type in threat.get("threatTypes", []) if isinstance(threat_type, str)
    }))
    labels = ", ".join(threat_types) if threat_types else "a threat list"
    return SafeBrowsingFinding(
        status="flagged",
        detail=f"Google Safe Browsing matched this URL: {labels}.",
        threat_types=threat_types,
    )
