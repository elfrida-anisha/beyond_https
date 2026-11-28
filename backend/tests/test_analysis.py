import asyncio
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.providers.google_safe_browsing import check_url
from app.providers.urlvet import analyze_url as analyze_urlvet
from app.schemas import AnalyzeLinkRequest

client = TestClient(app)


def test_link_normalization_keeps_path_and_query_but_drops_fragment():
    request = AnalyzeLinkRequest(url="HTTPS://Example.COM/path?a=1#section")
    assert request.url == "https://example.com/path?a=1"


def test_link_validation_rejects_credentials_and_non_http_schemes():
    for url in ("https://user:pass@example.com/", "javascript:alert(1)"):
        try:
            AnalyzeLinkRequest(url=url)
        except ValueError:
            pass
        else:
            raise AssertionError(f"Expected validation failure for {url!r}")


def test_link_endpoint_reports_http_and_lookalike_signals_without_calling_feeds():
    response = client.post("/v1/analyze-link", json={"url": "http://paypa1.example/"})
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] in {"caution", "high"}
    codes = {signal["code"] for signal in data["signals"]}
    assert "unencrypted_http" in codes
    assert "possible_brand_lookalike" in codes
    assert data["ai_explanation"] is None


def test_no_evidence_is_unknown_not_safe():
    response = client.post("/v1/analyze-link", json={"url": "https://example.com/"})
    assert response.status_code == 200
    assert response.json()["verdict"] == "unknown"
    assert response.json()["risk_score"] == 0


def test_safe_browsing_missing_key_is_explicit():
    result = asyncio.run(check_url("https://example.com/", None))
    assert result.status == "not_configured"


def test_urlvet_missing_endpoint_is_explicit():
    result = asyncio.run(analyze_urlvet("https://example.com/", None))
    assert result.status == "not_configured"


def test_urlvet_result_is_parsed_and_exact_url_is_sent_to_local_scanner():
    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {
                "result": {"verdict": "Risky", "final_score": 12},
                "incomplete": False,
            }

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, endpoint, *, params):
            assert endpoint == "http://scanner.local:8080/api/v1/analyze"
            assert params == {"url": "https://example.com/path?q=1"}
            return Response()

    with patch("app.providers.urlvet.httpx.AsyncClient", return_value=Client()):
        result = asyncio.run(analyze_urlvet("https://example.com/path?q=1", "http://scanner.local:8080/"))

    assert result.status == "checked"
    assert result.verdict == "Risky"
    assert result.final_score == 12


def test_urlvet_risk_contributes_evidence_only_when_opted_in(monkeypatch):
    from app.providers.urlvet import UrlVetFinding

    async def flagged(*args):
        return UrlVetFinding(status="checked", detail="Self-hosted scan", verdict="Risky", final_score=10)

    monkeypatch.setattr("app.main.analyze_urlvet", flagged)
    response = client.post(
        "/v1/analyze-link",
        json={"url": "https://example.com/malware", "include_urlvet": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "high"
    assert {item["code"] for item in data["signals"]} == {"urlvet_risk_assessment"}
    assert next(source for source in data["sources"] if source["name"] == "Self-hosted url.vet")["status"] == "checked"


def test_free_hosting_credential_trap_detected():
    response = client.post("/v1/analyze-link", json={"url": "https://paypal-verify.firebaseapp.com/login"})
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "free_host_credential_trap" in codes
    assert data["verdict"] in {"caution", "high"}


def test_homoglyph_brand_spoofing_detected():
    # IDN label for Cyrillic 'о' in google: xn--ggle-55da (gооgle)
    response = client.post("/v1/analyze-link", json={"url": "https://xn--ggle-55da.com/"})
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "homoglyph_brand_spoofing" in codes


def test_browser_in_browser_and_reverse_proxy_mitm_in_session():
    response = client.post(
        "/v1/analyze-browser-session",
        json={
            "top_level_host": "attacker-auth-portal.com",
            "domains": [
                {"host": "login.microsoftonline.com", "request_count": 5, "resource_types": ["script", "xmlhttprequest"]},
                {"host": "attacker-auth-portal.com", "request_count": 10, "resource_types": ["main_frame"]}
            ],
            "cross_host_post_count": 1,
            "redirects": [],
            "page_forms": {
                "form_count": 1,
                "password_form_count": 1,
                "cross_host_password_form_count": 0,
                "bitb_detected": True
            }
        }
    )
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "browser_in_browser_detected" in codes
    assert "reverse_proxy_mitm_indicator" in codes
    assert data["verdict"] == "high"


def test_canonical_domain_yields_verified_low_verdict():
    response = client.post("/v1/analyze-link", json={"url": "https://github.com/torvalds/linux"})
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "verified_canonical_domain" in codes
    assert data["verdict"] == "low"
    assert data["confidence"] == "high"
    assert data["risk_score"] == 0


def test_tranco_top_50k_domain_ignores_telemetry_noise():
    response = client.post(
        "/v1/analyze-browser-session",
        json={
            "top_level_host": "excalidraw.com",
            "domains": [{"host": f"cdn{i}.example.org", "request_count": 1, "resource_types": ["script"]} for i in range(16)],
            "cross_host_post_count": 2,
            "redirects": [],
        },
    )
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "verified_canonical_domain" in codes
    assert "cross_host_post" not in codes
    assert "many_external_hosts" not in codes
    assert data["verdict"] == "low"
    assert data["confidence"] == "high"
    assert data["risk_score"] == 0


def test_payment_checkout_link_not_marked_safe():
    response = client.post(
        "/v1/analyze-link",
        json={"url": "https://rzp.io/rzp/umsh2026"},
    )
    assert response.status_code == 200
    data = response.json()
    codes = {signal["code"] for signal in data["signals"]}
    assert "direct_payment_link" in codes
    assert "verified_canonical_domain" not in codes
    assert data["verdict"] == "caution"
    assert data["risk_score"] >= 35



