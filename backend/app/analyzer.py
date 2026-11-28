from __future__ import annotations

import gzip
import ipaddress
from difflib import SequenceMatcher
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from app.schemas import BrowserSessionRequest, Signal


Verdict = Literal["low", "caution", "high", "unknown"]
Confidence = Literal["low", "medium", "high"]

BRANDS: dict[str, tuple[str, ...]] = {
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de"),
    "flipkart": ("flipkart.com",),
    "google": ("google.com", "google.co.in", "google.co.uk", "google.de"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "paypal": ("paypal.com", "paypal.in", "paypal.co.uk"),
    "paytm": ("paytm.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "icici": ("icicibank.com", "icici.bank.in"),
    "hdfc": ("hdfcbank.com", "hdfc.bank.in"),
}

FREE_HOSTING_PLATFORMS: tuple[str, ...] = (
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "glitch.me",
    "ngrok-free.app",
    "duckdns.org",
    "surge.sh",
    "render.com",
    "000webhostapp.com",
    "github.io",
)

SENSITIVE_AUTH_KEYWORDS: set[str] = {
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "secure", "account", "banking", "wallet", "recover", "security",
    "update", "auth", "portal", "support", "kyc", "credential", "password",
}

FINANCIAL_ACCESS_KEYWORDS: set[str] = {
    "atm", "bank", "banking", "card", "credit", "debit", "netbanking", "upi",
}

IDENTITY_PROVIDER_HOSTS: tuple[str, ...] = (
    "login.microsoftonline.com",
    "accounts.google.com",
    "appleid.apple.com",
    "auth.okta.com",
    "login.live.com",
    "github.com",
)

HOMOGLYPH_MAP: dict[str, str] = {
    "а": "a", "с": "c", "е": "e", "о": "o", "р": "p", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ո": "n", "օ": "o",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t",
}

_FALLBACK_CANONICAL_DOMAINS: frozenset[str] = frozenset({
    "google.com", "google.co.in", "google.co.uk", "google.de",
    "youtube.com", "facebook.com", "amazon.com", "amazon.in", "amazon.co.uk",
    "apple.com", "microsoft.com", "wikipedia.org", "yahoo.com", "reddit.com",
    "netflix.com", "instagram.com", "linkedin.com", "twitter.com", "x.com",
    "github.com", "cloudflare.com", "openai.com", "zoom.us", "ebay.com",
    "bing.com", "whatsapp.com", "spotify.com", "twitch.tv", "paypal.com",
    "adobe.com", "dropbox.com", "stackoverflow.com", "medium.com", "walmart.com",
})


def _load_canonical_domains() -> frozenset[str]:
    data_path = Path(__file__).resolve().parent / "data" / "top-domains.txt.gz"
    if not data_path.exists():
        return _FALLBACK_CANONICAL_DOMAINS
    try:
        with gzip.open(data_path, "rt", encoding="utf-8") as f:
            loaded = {line.strip().lower() for line in f if line.strip()}
        return frozenset(loaded | _FALLBACK_CANONICAL_DOMAINS)
    except OSError:
        return _FALLBACK_CANONICAL_DOMAINS


CANONICAL_TOP_DOMAINS: frozenset[str] = _load_canonical_domains()


def is_canonical_domain(host: str) -> bool:
    """Fast O(1) suffix lookup against the Tranco top-50k canonical domain set."""
    labels = host.lower().split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in CANONICAL_TOP_DOMAINS:
            return True
    return False


def decode_and_normalize_homoglyphs(label: str) -> str:
    decoded = label
    if label.startswith("xn--"):
        try:
            decoded = label.encode("ascii").decode("idna")
        except Exception:
            decoded = label
    return "".join(HOMOGLYPH_MAP.get(char, char) for char in decoded.lower())


def check_brand_subdomain_trap(host: str) -> bool:
    labels = host.split(".")
    if len(labels) < 3:
        return False
    for brand, official_domains in BRANDS.items():
        if any(host == domain or host.endswith(f".{domain}") for domain in official_domains):
            continue
        subdomain_part = ".".join(labels[:-2])
        if brand in subdomain_part.lower():
            return True
    return False


def verify_request_metadata(payload: BrowserSessionRequest) -> list[Signal]:
    """Turn observed metadata into bounded, explainable rule findings."""
    signals: list[Signal] = []

    try:
        ipaddress.ip_address(payload.top_level_host)
    except ValueError:
        pass
    else:
        signals.append(Signal(
            code="ip_literal_host",
            summary="The page uses a raw IP address instead of a recognizable domain.",
            points=30,
        ))

    labels = payload.top_level_host.split(".")
    has_idn = any(label.startswith("xn--") for label in labels)
    if has_idn:
        signals.append(Signal(
            code="internationalized_domain",
            summary="The domain contains an internationalized label that can resemble other characters.",
            points=30,
        ))

    # Homoglyph brand impersonation check
    normalized_labels = [decode_and_normalize_homoglyphs(label) for label in labels]
    for brand, official_domains in BRANDS.items():
        if any(payload.top_level_host == domain or payload.top_level_host.endswith(f".{domain}") for domain in official_domains):
            continue
        if any(brand in norm_label for norm_label in normalized_labels):
            signals.append(Signal(
                code="homoglyph_brand_spoofing",
                summary=f"The domain uses visually deceptive characters to impersonate {brand.title()}.",
                points=40,
            ))
            break

    if len(labels) >= 5:
        signals.append(Signal(
            code="deeply_nested_domain",
            summary="The page uses an unusually deeply nested hostname.",
            points=10,
        ))

    if check_brand_subdomain_trap(payload.top_level_host):
        signals.append(Signal(
            code="brand_in_subdomain_trap",
            summary="A recognized brand name appears as a subdomain on an unrelated root domain.",
            points=35,
        ))

    # Free hosting / dynamic DNS abuse check
    is_free_hosting = any(payload.top_level_host.endswith(f".{platform}") for platform in FREE_HOSTING_PLATFORMS)
    has_auth_keyword = any(kw in payload.top_level_host.lower() for kw in SENSITIVE_AUTH_KEYWORDS)
    has_brand_keyword = any(brand in payload.top_level_host.lower() for brand in BRANDS)
    has_financial_keyword = any(kw in payload.top_level_host.lower() for kw in FINANCIAL_ACCESS_KEYWORDS)
    has_passwords = bool(payload.page_forms and payload.page_forms.password_form_count > 0)
    if is_free_hosting and (has_auth_keyword or has_brand_keyword or has_financial_keyword or has_passwords):
        signals.append(Signal(
            code="free_host_credential_trap",
            summary="The page is hosted on a free/shared platform and uses a bank brand, financial access term, authentication keyword, or password form. Treat it as high risk unless independently verified.",
            points=60,
        ))

    is_canonical = not is_free_hosting and is_canonical_domain(payload.top_level_host)

    if payload.cross_host_post_count and not is_canonical:
        signals.append(Signal(
            code="cross_host_post",
            summary="The page sent a POST request to a different hostname.",
            points=30,
        ))

    if payload.page_forms and payload.page_forms.cross_host_password_form_count:
        signals.append(Signal(
            code="cross_host_password_form",
            summary="A password form submits to a different hostname than the page.",
            points=40,
        ))

    # Browser-in-the-Browser (BitB) simulated popup check
    if payload.page_forms and payload.page_forms.bitb_detected:
        signals.append(Signal(
            code="browser_in_browser_detected",
            summary="A simulated browser popup window or fake address bar was detected inside the page DOM.",
            points=50,
        ))

    # Reverse-proxy / MitM authentication indicator
    is_official_auth = any(
        payload.top_level_host == domain or payload.top_level_host.endswith(f".{domain}")
        for domain in ("microsoft.com", "google.com", "apple.com", "okta.com", "live.com", "github.com")
    )
    contacted_hosts = {item.host for item in payload.domains}
    contacts_auth_provider = any(auth_host in contacted_hosts for auth_host in IDENTITY_PROVIDER_HOSTS)
    if not is_official_auth and contacts_auth_provider and (payload.cross_host_post_count > 0 or has_passwords):
        signals.append(Signal(
            code="reverse_proxy_mitm_indicator",
            summary="The page communicates with external authentication infrastructure while hosting password fields or cross-origin submissions.",
            points=40,
        ))

    if payload.tls_state in {"insecure", "broken"}:
        signals.append(Signal(
            code="tls_connection_problem",
            summary=(
                "Chrome reported a problem with the page's TLS connection."
                if payload.tls_state == "broken"
                else "Chrome reported that the page's TLS connection is not fully secure."
            ),
            points=35 if payload.tls_state == "broken" else 25,
        ))

    redirect_hosts = {payload.top_level_host}
    for hop in payload.redirects:
        redirect_hosts.add(hop.from_host)
        redirect_hosts.add(hop.to_host)
    if len(redirect_hosts) >= 4:
        signals.append(Signal(
            code="multi_domain_redirect_chain",
            summary="The top-level page redirect chain passed through several different hostnames.",
            points=20,
        ))

    external_hosts = {item.host for item in payload.domains if item.host != payload.top_level_host}
    if len(external_hosts) >= 15 and not is_canonical:
        signals.append(Signal(
            code="many_external_hosts",
            summary="The page contacted an unusually large number of different hostnames.",
            points=10,
        ))

    has_critical_issue = any(s.code in {"browser_in_browser_detected", "cross_host_password_form", "homoglyph_brand_spoofing"} for s in signals)
    if is_canonical and not has_critical_issue:
        signals.append(Signal(
            code="verified_canonical_domain",
            summary="The page belongs to a recognized, high-reputation canonical service.",
            points=0,
        ))

    return signals


def verify_link(url: str, host: str) -> list[Signal]:
    """Add conservative URL-only findings for an explicitly submitted link."""
    signals: list[Signal] = []
    parsed = urlsplit(url)
    if parsed.scheme == "http":
        signals.append(Signal(
            code="unencrypted_http",
            summary="This link uses HTTP, so the connection is not encrypted.",
            points=20,
        ))

    labels = host.split(".")
    # Homoglyph check on link URL
    normalized_labels = [decode_and_normalize_homoglyphs(label) for label in labels]
    for brand, official_domains in BRANDS.items():
        if any(host == domain or host.endswith(f".{domain}") for domain in official_domains):
            continue
        if any(brand in norm_label for norm_label in normalized_labels):
            signals.append(Signal(
                code="homoglyph_brand_spoofing",
                summary=f"The domain uses visually deceptive characters to impersonate {brand.title()}.",
                points=40,
            ))
            break

    # Lookalike check
    for brand, official_domains in BRANDS.items():
        if any(host == domain or host.endswith(f".{domain}") for domain in official_domains):
            continue
        if any(SequenceMatcher(None, label, brand).ratio() >= 0.82 for label in labels[:-1]):
            signals.append(Signal(
                code="possible_brand_lookalike",
                summary=f"A hostname label resembles {brand.title()}, but this is not one of its recognized official domains.",
                points=30,
            ))
            break

    if check_brand_subdomain_trap(host):
        signals.append(Signal(
            code="brand_in_subdomain_trap",
            summary="A recognized brand name appears as a subdomain on an unrelated root domain.",
            points=35,
        ))

    # Free hosting check for link
    payment_link_hosts = {"rzp.io", "pages.razorpay.com", "buy.stripe.com", "paypal.me"}
    redirect_or_form_hosts = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "rebrand.ly", "tiny.cc", "forms.gle", "linktr.ee"}
    is_payment_link = any(host == p or host.endswith(f".{p}") for p in payment_link_hosts)
    is_redirect_or_form = any(host == r or host.endswith(f".{r}") for r in redirect_or_form_hosts)
    if is_payment_link:
        signals.append(Signal(
            code="direct_payment_link",
            summary="This link opens a third-party payment checkout page. Verify the recipient before paying any registration, job, or verification fee.",
            points=35,
        ))

    is_free_hosting = any(host.endswith(f".{platform}") for platform in FREE_HOSTING_PLATFORMS)
    has_auth_keyword = any(kw in host.lower() or kw in parsed.path.lower() for kw in SENSITIVE_AUTH_KEYWORDS)
    has_brand_keyword = any(brand in host.lower() for brand in BRANDS)
    has_financial_keyword = any(kw in host.lower() for kw in FINANCIAL_ACCESS_KEYWORDS)
    if is_free_hosting and (has_auth_keyword or has_brand_keyword or has_financial_keyword):
        signals.append(Signal(
            code="free_host_credential_trap",
            summary="The link is hosted on a free/shared platform and uses a bank brand, financial access term, or authentication keyword. Treat it as high risk unless independently verified.",
            points=60,
        ))

    is_canonical = not is_free_hosting and not is_payment_link and not is_redirect_or_form and is_canonical_domain(host)
    has_critical_issue = any(s.code in {"homoglyph_brand_spoofing", "possible_brand_lookalike", "brand_in_subdomain_trap"} for s in signals)
    if is_canonical and not has_critical_issue:
        signals.append(Signal(
            code="verified_canonical_domain",
            summary="The link belongs to a recognized, high-reputation canonical service.",
            points=0,
        ))

    return signals


def aggregate_findings(signals: list[Signal]) -> tuple[int, Verdict, Confidence, str]:
    score = max(0, min(100, sum(signal.points for signal in signals)))
    has_canonical = any(signal.code == "verified_canonical_domain" for signal in signals)
    if not signals:
        return (
            0,
            "unknown",
            "low",
            "No configured rule matched. This limited check cannot confirm that the page is safe.",
        )
    if score >= 60:
        return (
            score,
            "high",
            "medium",
            "Avoid entering credentials or payment details until you verify the site independently.",
        )
    if score >= 25:
        confidence: Confidence = "low" if score < 35 else "medium"
        return (
            score,
            "caution",
            confidence,
            "Check the destination and page context before sharing sensitive information.",
        )
    if has_canonical:
        return (
            score,
            "low",
            "high",
            "Recognized canonical service with established domain authority.",
        )
    return (
        score,
        "low",
        "low",
        "Only weak indicators were found. A low score is not a guarantee of safety.",
    )
