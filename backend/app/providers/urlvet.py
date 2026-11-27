from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class UrlVetFinding:
    status: str
    detail: str | None = None
    verdict: str | None = None
    final_score: int | None = None
    incomplete: bool = False


async def analyze_url(url: str, api_base_url: str | None) -> UrlVetFinding:
    """Ask a user-configured url.vet instance to analyze an exact URL."""
    if not api_base_url:
        return UrlVetFinding(
            status="not_configured",
            detail="Set URLVET_API_BASE_URL to your self-hosted url.vet server.",
        )

    endpoint = f"{api_base_url.rstrip('/')}/api/v1/analyze"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=3.0)) as client:
            response = await client.get(endpoint, params={"url": url})
    except httpx.TimeoutException:
        return UrlVetFinding(status="unavailable", detail="The url.vet scan timed out.")
    except httpx.HTTPError:
        return UrlVetFinding(status="unavailable", detail="The configured url.vet server could not be reached.")

    if response.status_code == 429:
        return UrlVetFinding(status="rate_limited", detail="The url.vet rate limit was reached.")
    if response.status_code != 200:
        return UrlVetFinding(status="unavailable", detail=f"url.vet returned HTTP {response.status_code}.")
    try:
        body = response.json()
    except ValueError:
        return UrlVetFinding(status="unavailable", detail="url.vet returned an unreadable result.")
    if not isinstance(body, dict):
        return UrlVetFinding(status="unavailable", detail="url.vet returned an unreadable result.")

    result = body.get("result", body)
    if not isinstance(result, dict):
        return UrlVetFinding(status="unavailable", detail="url.vet returned an unreadable result.")
    raw_verdict = result.get("verdict")
    if not isinstance(raw_verdict, str) or raw_verdict.lower() not in {"safe", "suspicious", "risky"}:
        return UrlVetFinding(status="unavailable", detail="url.vet did not return a recognized verdict.")
    verdict = raw_verdict.capitalize()
    try:
        final_score = int(result.get("final_score", body.get("trust_score")))
    except (TypeError, ValueError):
        return UrlVetFinding(status="unavailable", detail="url.vet did not return a usable trust score.")
    if not 0 <= final_score <= 100:
        return UrlVetFinding(status="unavailable", detail="url.vet returned an invalid trust score.")

    incomplete = body.get("incomplete") is True
    detail = f"Self-hosted url.vet verdict: {verdict}; trust score {final_score}/100."
    if incomplete:
        detail += " The scan was incomplete."
    return UrlVetFinding(
        status="incomplete" if incomplete else "checked",
        detail=detail,
        verdict=verdict,
        final_score=final_score,
        incomplete=incomplete,
    )
