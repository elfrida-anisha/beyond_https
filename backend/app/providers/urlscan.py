from __future__ import annotations

from dataclasses import dataclass
import re

import httpx


@dataclass(frozen=True)
class UrlscanFinding:
    status: str
    detail: str | None = None
    flagged_count: int = 0
    max_score: int | None = None


def _error_detail(response: httpx.Response) -> str:
    """Extract a short provider message without assuming every 403 is a bad key."""
    message: str | None = None
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        for key in ("message", "description", "detail"):
            value = body.get(key)
            if isinstance(value, str) and value.strip():
                message = value.strip()
                break
        if not message and isinstance(body.get("errors"), list) and body["errors"]:
            error = body["errors"][0]
            if isinstance(error, dict):
                for key in ("detail", "description", "title"):
                    value = error.get(key)
                    if isinstance(value, str) and value.strip():
                        message = value.strip()
                        break
    if not message:
        message = response.text.strip()
    message = re.sub(r"\s+", " ", message)
    return message[:240] if message else f"Provider returned HTTP {response.status_code}."


async def lookup_recent_host_reports(host: str, api_key: str | None) -> UrlscanFinding:
    """Search urlscan.io history only; never submit or crawl a URL here."""
    if not api_key:
        return UrlscanFinding(
            status="not_configured",
            detail="Set URLSCAN_API_KEY on the backend to enable this lookup.",
        )

    query = f"page.domain:{host} AND date:>now-30d"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=2.0)) as client:
            response = await client.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": query, "size": 10, "datasource": "scans"},
                headers={"api-key": api_key},
            )
    except httpx.TimeoutException:
        return UrlscanFinding(status="unavailable", detail="The lookup timed out.")
    except httpx.HTTPError:
        return UrlscanFinding(status="unavailable", detail="The lookup service could not be reached.")

    if response.status_code == 429:
        return UrlscanFinding(status="rate_limited", detail="The provider rate limit was reached.")
    if response.status_code == 401:
        return UrlscanFinding(status="provider_error", detail="urlscan.io did not accept the configured API key.")
    if response.status_code == 403:
        detail = _error_detail(response)
        return UrlscanFinding(status="access_restricted", detail=f"urlscan.io denied this action: {detail}")
    if response.status_code != 200:
        return UrlscanFinding(status="unavailable", detail=f"The provider returned HTTP {response.status_code}.")

    try:
        results = response.json().get("results", [])
    except (ValueError, AttributeError):
        return UrlscanFinding(status="unavailable", detail="The provider returned an unreadable result.")

    flagged_scores: list[int] = []
    for result in results if isinstance(results, list) else []:
        if not isinstance(result, dict):
            continue
        verdicts = result.get("verdicts", {})
        if not isinstance(verdicts, dict):
            continue
        verdict = verdicts.get("urlscan", {})
        if not isinstance(verdict, dict):
            continue
        raw_score = verdict.get("score", 0)
        try:
            score = int(raw_score)
        except (TypeError, ValueError):
            score = 0
        categories = verdict.get("categories", [])
        categories = {str(category).lower() for category in categories} if isinstance(categories, list) else set()
        if score >= 50 or categories.intersection({"phishing", "malware", "scam"}):
            flagged_scores.append(score)

    if flagged_scores:
        return UrlscanFinding(
            status="flagged",
            detail=f"{len(flagged_scores)} recent report(s) were flagged; review before acting.",
            flagged_count=len(flagged_scores),
            max_score=max(flagged_scores),
        )
    if results:
        return UrlscanFinding(
            status="no_recent_flagged_result",
            detail="Recent reports were found, but none had a positive malicious verdict.",
        )
    return UrlscanFinding(status="no_recent_results", detail="No recent matching scan was found.")
