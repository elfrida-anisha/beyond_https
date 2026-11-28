from __future__ import annotations

import os
import asyncio
from datetime import datetime, timezone
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

from app.analyzer import aggregate_findings, verify_request_metadata
from app.providers.urlscan import lookup_recent_host_reports
from app.providers.google_safe_browsing import check_url as check_google_safe_browsing
from app.providers.groq_explainer import explain_findings
from app.providers.rdap import check_domain_age
from app.providers.urlvet import analyze_url as analyze_urlvet
from app.schemas import AnalyzeLinkRequest, BrowserSessionRequest, BrowserSessionResponse, HistoryVisitRequest, Signal, Source
from app.analyzer import verify_link
from app.dashboard import DASHBOARD_HTML
from app.history_store import clear_visits, clean_visit_url, list_visits, owner_hash, save_visit

load_dotenv()


app = FastAPI(
    title="Beyond HTTPS Analysis API",
    version="0.1.0",
    description="Explainable risk analysis based on privacy-bounded browser request metadata.",
)

# Lock production CORS to the published extension ID when configured. For unpacked local
# development, Chrome assigns a temporary ID, so retain the extension-origin pattern.
extension_id = os.environ.get("CHROME_EXTENSION_ID", "").strip()
app.add_middleware(
    CORSMiddleware,
    allow_origins=[f"chrome-extension://{extension_id}"] if extension_id else [],
    allow_origin_regex=None if extension_id else r"^chrome-extension://[a-p]{32}$",
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


@app.get("/v1/config")
def public_config() -> dict[str, bool]:
    return {"history_storage_configured": bool(os.environ.get("POSTGRES_URL") or os.environ.get("DATABASE_URL"))}


def _history_owner(authorization: str | None) -> str:
    try:
        return owner_hash(authorization)
    except ValueError as error:
        raise HTTPException(status_code=401, detail=str(error)) from error


@app.post("/v1/history")
def add_history_visit(
    payload: HistoryVisitRequest,
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, object]:
    device_hash = _history_owner(authorization)
    safe_url, host = clean_visit_url(payload.url)
    try:
        visit = save_visit(device_hash, safe_url, host)
    except OverflowError as error:
        raise HTTPException(status_code=429, detail=str(error)) from error
    except Exception as error:
        raise HTTPException(status_code=503, detail="History storage is unavailable. Configure Postgres and apply the history migration.") from error
    return {"visit": visit}


@app.get("/v1/history")
def get_history(authorization: str | None = Header(default=None, alias="Authorization")) -> dict[str, object]:
    device_hash = _history_owner(authorization)
    try:
        visits = list_visits(device_hash)
    except Exception as error:
        raise HTTPException(status_code=503, detail="History storage is unavailable. Configure Postgres and apply the history migration.") from error
    return {"visits": visits}


@app.delete("/v1/history")
def delete_history(authorization: str | None = Header(default=None, alias="Authorization")) -> dict[str, int]:
    device_hash = _history_owner(authorization)
    try:
        return {"deleted": clear_visits(device_hash)}
    except Exception as error:
        raise HTTPException(status_code=503, detail="History storage is unavailable. Configure Postgres and apply the history migration.") from error


@app.post("/v1/analyze-browser-session", response_model=BrowserSessionResponse)
async def analyze_browser_session(payload: BrowserSessionRequest) -> BrowserSessionResponse:
    signals = verify_request_metadata(payload)
    if payload.tls_state:
        tls_detail = {
            "secure": "Chrome reports a secure TLS connection. This does not prove the site is legitimate.",
            "insecure": "Chrome reports an insecure TLS connection.",
            "broken": "Chrome reports a broken TLS connection.",
        }[payload.tls_state]
        tls_status = payload.tls_state
    else:
        tls_detail = "TLS details are unavailable in this Chrome version or for this request."
        tls_status = "not_observed"
    return await _build_assessment(
        host=payload.top_level_host,
        reputation_url=f"https://{payload.top_level_host}/",
        signals=signals,
        include_urlscan=payload.include_urlscan,
        include_google=payload.include_google_safe_browsing,
        include_domain_age=payload.include_domain_age,
        include_urlvet=payload.include_urlvet,
        include_groq=payload.include_groq_explanation,
        tls_status=tls_status,
        tls_detail=(
            f"{tls_detail} Certificate SHA-256: {payload.tls_certificate_sha256.lower()}"
            if payload.tls_certificate_sha256 else tls_detail
        ),
    )


@app.post("/v1/analyze-link", response_model=BrowserSessionResponse)
async def analyze_link(payload: AnalyzeLinkRequest) -> BrowserSessionResponse:
    parts = urlsplit(payload.url)
    host = parts.hostname or ""
    metadata = BrowserSessionRequest(
        top_level_host=host,
        domains=[],
        cross_host_post_count=0,
        redirects=[],
    )
    signals = verify_request_metadata(metadata)
    signals.extend(verify_link(payload.url, host))
    return await _build_assessment(
        host=host,
        reputation_url=payload.url,
        signals=signals,
        include_urlscan=payload.include_urlscan,
        include_google=payload.include_google_safe_browsing,
        include_domain_age=payload.include_domain_age,
        include_urlvet=payload.include_urlvet,
        include_groq=payload.include_groq_explanation,
        tls_status="not_observed",
        tls_detail="A pasted link check does not observe the browser's TLS connection.",
    )


async def _build_assessment(
    *,
    host: str,
    reputation_url: str,
    signals: list[Signal],
    include_urlscan: bool,
    include_google: bool,
    include_domain_age: bool,
    include_urlvet: bool,
    include_groq: bool,
    tls_status: str,
    tls_detail: str,
) -> BrowserSessionResponse:
    sources = [Source(name="local_rules", status="checked")]
    sources.append(Source(name="TLS connection", status=tls_status, detail=tls_detail))

    urlscan_task = (
        lookup_recent_host_reports(host, os.environ.get("URLSCAN_API_KEY"))
        if include_urlscan else None
    )
    google_task = (
        check_google_safe_browsing(reputation_url, os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY"))
        if include_google else None
    )
    age_task = check_domain_age(host) if include_domain_age else None
    urlvet_task = (
        analyze_urlvet(reputation_url, os.environ.get("URLVET_API_BASE_URL"))
        if include_urlvet else None
    )
    urlscan_result, google_result, age_result, urlvet_result = await asyncio.gather(
        urlscan_task or asyncio.sleep(0, result=None),
        google_task or asyncio.sleep(0, result=None),
        age_task or asyncio.sleep(0, result=None),
        urlvet_task or asyncio.sleep(0, result=None),
    )

    if urlscan_result:
        sources.append(Source(name="urlscan.io", status=urlscan_result.status, detail=urlscan_result.detail))
        if urlscan_result.status == "flagged":
            signals.append(Signal(
                code="urlscan_recent_positive",
                summary="Recent urlscan.io reports have a positive malicious verdict; historical reports can be stale or incorrect.",
                points=35,
            ))
    else:
        sources.append(Source(name="urlscan.io", status="not_requested"))

    if google_result:
        sources.append(Source(name="Google Safe Browsing", status=google_result.status, detail=google_result.detail))
        if google_result.status == "flagged":
            signals.append(Signal(
                code="google_safe_browsing_match",
                summary="Google Safe Browsing matched the host root URL against a threat list.",
                points=50,
            ))
    else:
        sources.append(Source(name="Google Safe Browsing", status="not_requested"))

    if age_result:
        sources.append(Source(name="RDAP domain registration", status=age_result.status, detail=age_result.detail))
        if age_result.status == "recent":
            signals.append(Signal(
                code="recent_domain_registration",
                summary="The domain was registered within the last 30 days. New domains can be legitimate, but this is a caution signal.",
                points=15,
            ))
    else:
        sources.append(Source(name="RDAP domain registration", status="not_requested"))

    if urlvet_result:
        sources.append(Source(name="Self-hosted url.vet", status=urlvet_result.status, detail=urlvet_result.detail))
        if urlvet_result.verdict in {"Suspicious", "Risky"}:
            risk_points = 100 - (urlvet_result.final_score or 0)
            if urlvet_result.verdict == "Suspicious":
                risk_points = max(25, risk_points)
            else:
                risk_points = max(60, risk_points)
            signals.append(Signal(
                code="urlvet_risk_assessment",
                summary=(
                    f"Self-hosted url.vet assessed this URL as {urlvet_result.verdict.lower()} "
                    f"(trust score {urlvet_result.final_score}/100)."
                ),
                points=min(100, risk_points),
            ))
    else:
        sources.append(Source(name="Self-hosted url.vet", status="not_requested"))

    score, verdict, confidence, recommendation = aggregate_findings(signals)
    ai_explanation = None
    if include_groq:
        status, detail, ai_explanation = await explain_findings(
            host,
            signals,
            sources,
            os.environ.get("GROQ_API_KEY"),
            os.environ.get("GROQ_MODEL", "openai/gpt-oss-20b"),
        )
        sources.append(Source(name="Groq AI explanation", status=status, detail=detail))
    else:
        sources.append(Source(name="Groq AI explanation", status="not_requested"))

    return BrowserSessionResponse(
        verdict=verdict,
        risk_score=score,
        confidence=confidence,
        signals=signals,
        sources=sources,
        recommendation=recommendation,
        ai_explanation=ai_explanation,
        checked_at=datetime.now(timezone.utc).isoformat(),
    )
