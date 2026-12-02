from __future__ import annotations

import json

from header_replay.models import PageSnapshot, SimulationReport, Violation
from header_replay.report import render_html, render_json, report_to_dict


def make_report() -> SimulationReport:
    return SimulationReport(
        url="https://example.com",
        candidate_headers={"Content-Security-Policy": "default-src 'self'"},
        started_at="2026-12-03T00:00:00+00:00",
        duration_ms=1234,
        baseline=PageSnapshot(
            url="https://example.com",
            status=200,
            title="Example",
            text_length=100,
            screenshot_base64="aGVsbG8=",
        ),
        candidate=PageSnapshot(
            url="https://example.com",
            status=200,
            title="Example",
            text_length=90,
            screenshot_base64="d29ybGQ=",
        ),
        violations=[
            Violation(
                source="csp",
                directive="script-src",
                blocked_uri="https://cdn.example.net/app.js",
                message="Blocked by CSP",
            )
        ],
        recommendations=["Add https://cdn.example.net to script-src"],
        passed=False,
    )


def test_json_excludes_screenshots_by_default() -> None:
    report = make_report()

    data = report_to_dict(report)

    assert "screenshot_base64" not in data["baseline"]
    assert json.loads(render_json(report))["passed"] is False


def test_html_contains_screenshots_and_escapes() -> None:
    report = make_report()
    report.candidate_headers["X-Test"] = "<script>alert(1)</script>"

    output = render_html(report)

    assert "data:image/png;base64,aGVsbG8=" in output
    assert "data:image/png;base64,d29ybGQ=" in output
    assert "<script>alert(1)</script>" not in output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output
