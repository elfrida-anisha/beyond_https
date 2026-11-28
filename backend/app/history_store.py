from __future__ import annotations

import hashlib
import os
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .schemas import HistoryVisitRequest

_TOKEN_PATTERN = re.compile(r"^beyond_[A-Za-z0-9_-]{43}$")


def owner_hash(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise ValueError("A dashboard sync key is required")
    token = authorization[7:].strip()
    if not _TOKEN_PATTERN.fullmatch(token):
        raise ValueError("The dashboard sync key is invalid")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def clean_visit_url(value: str) -> tuple[str, str]:
    normalized = HistoryVisitRequest(url=value).url
    parts = urlsplit(normalized)
    # Keep query parameter names for context, but discard values that may contain tokens.
    redacted_query = urlencode([(key, "") for key, _ in parse_qsl(parts.query, keep_blank_values=True)])
    safe_url = urlunsplit((parts.scheme, parts.netloc, parts.path, redacted_query, ""))
    return safe_url, (parts.hostname or "").lower()


def _connect():
    database_url = os.environ.get("POSTGRES_URL") or os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("History database is not configured")
    import psycopg

    return psycopg.connect(database_url, connect_timeout=8)


def save_visit(device_hash: str, url: str, host: str) -> dict[str, str]:
    with _connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO visit_history (device_hash, url, host)
                SELECT %s, %s, %s
                WHERE (
                    SELECT count(*) FROM visit_history
                    WHERE device_hash = %s AND visited_at > now() - interval '1 day'
                ) < 2000
                RETURNING id, visited_at
                """,
                (device_hash, url, host, device_hash),
            )
            row = cursor.fetchone()
            if row is None:
                raise OverflowError("Daily history sync limit reached")
            row_id, visited_at = row
            cursor.execute(
                "DELETE FROM visit_history WHERE device_hash = %s AND visited_at < now() - interval '90 days'",
                (device_hash,),
            )
    return {"id": str(row_id), "url": url, "host": host, "visited_at": visited_at.isoformat()}


def list_visits(device_hash: str) -> list[dict[str, str]]:
    with _connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT id, url, host, visited_at
                FROM visit_history
                WHERE device_hash = %s
                ORDER BY visited_at DESC
                LIMIT 300
                """,
                (device_hash,),
            )
            rows = cursor.fetchall()
    return [
        {"id": str(row[0]), "url": row[1], "host": row[2], "visited_at": row[3].isoformat()}
        for row in rows
    ]


def clear_visits(device_hash: str) -> int:
    with _connect() as connection:
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM visit_history WHERE device_hash = %s", (device_hash,))
            return cursor.rowcount
