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
