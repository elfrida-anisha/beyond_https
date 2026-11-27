from __future__ import annotations

import ipaddress
from difflib import SequenceMatcher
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
    if any(label.startswith("xn--") for label in labels):
        signals.append(Signal(
            code="internationalized_domain",
            summary="The domain contains an internationalized label that can resemble other characters.",
            points=30,
        ))

    if len(labels) >= 5:
        signals.append(Signal(
            code="deeply_nested_domain",
            summary="The page uses an unusually deeply nested hostname.",
            points=10,
        ))

    if payload.cross_host_post_count:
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
    if len(external_hosts) >= 15:
        signals.append(Signal(
            code="many_external_hosts",
            summary="The page contacted an unusually large number of different hostnames.",
            points=10,
        ))

    return signals


def verify_link(url: str, host: str) -> list[Signal]:
    """Add conservative URL-only findings for an explicitly submitted link."""
    signals: list[Signal] = []
    if urlsplit(url).scheme == "http":
        signals.append(Signal(
            code="unencrypted_http",
            summary="This link uses HTTP, so the connection is not encrypted.",
            points=20,
        ))

    labels = host.split(".")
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
    return signals


def aggregate_findings(signals: list[Signal]) -> tuple[int, Verdict, Confidence, str]:
    score = min(100, sum(signal.points for signal in signals))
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
    return (
        score,
        "low",
        "low",
        "Only weak indicators were found. A low score is not a guarantee of safety.",
    )
