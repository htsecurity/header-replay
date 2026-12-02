from __future__ import annotations

import pytest

from header_replay.security import (
    merge_headers,
    origin_for,
    parse_header_arguments,
    validate_headers,
    validate_url,
)


def test_private_url_is_blocked_by_default() -> None:
    with pytest.raises(ValueError, match="private or special"):
        validate_url("http://127.0.0.1:8080")


def test_private_url_can_be_explicitly_allowed() -> None:
    assert (
        validate_url("http://127.0.0.1:8080", allow_private=True)
        == "http://127.0.0.1:8080"
    )


def test_parse_and_merge_headers() -> None:
    headers = parse_header_arguments(
        ["Content-Security-Policy: default-src 'self'", "X-Frame-Options: DENY"]
    )

    assert headers["Content-Security-Policy"] == "default-src 'self'"
    assert merge_headers(
        {"content-security-policy": "old", "server": "test"},
        headers,
    ) == {
        "server": "test",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
    }


def test_header_values_reject_line_breaks() -> None:
    with pytest.raises(ValueError, match="line break"):
        validate_headers({"X-Test": "ok\r\nInjected: true"})


def test_origin_for_http_urls() -> None:
    assert origin_for("https://cdn.example.com/lib/app.js") == "https://cdn.example.com"
    assert origin_for("http://localhost:8080/app.js") == "http://localhost:8080"
    assert origin_for("data:text/javascript,alert(1)") is None
