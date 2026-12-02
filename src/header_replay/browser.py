from __future__ import annotations

import base64
import re
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from playwright.sync_api import (
    Browser,
    Route,
    sync_playwright,
)
from playwright.sync_api import (
    Error as PlaywrightError,
)

from .models import PageSnapshot, SimulationReport, Violation
from .security import merge_headers, origin_for, validate_headers, validate_url

CSP_DIRECTIVES = {
    "script-src-elem": "script-src",
    "script-src-attr": "script-src",
    "style-src-elem": "style-src",
    "style-src-attr": "style-src",
}

INIT_SCRIPT = """
window.__headerReplayViolations = [];
document.addEventListener('securitypolicyviolation', (event) => {
  window.__headerReplayViolations.push({
    directive: event.effectiveDirective || event.violatedDirective || '',
    blocked_uri: event.blockedURI || '',
    document_uri: event.documentURI || '',
    source_file: event.sourceFile || '',
    line: event.lineNumber || 0,
    disposition: event.disposition || ''
  });
});
"""


def simulate(
    url: str,
    headers: dict[str, str],
    *,
    allow_private: bool = False,
    wait_ms: int = 1500,
    timeout_ms: int = 25_000,
    capture_screenshots: bool = True,
) -> SimulationReport:
    started = time.perf_counter()
    url = validate_url(url, allow_private=allow_private)
    headers = validate_headers(headers)
    started_at = datetime.now(UTC).isoformat()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            baseline = _load_page(
                browser,
                url,
                {},
                allow_private=allow_private,
                wait_ms=wait_ms,
                timeout_ms=timeout_ms,
                capture_screenshot=capture_screenshots,
            )
            candidate = _load_page(
                browser,
                url,
                headers,
                allow_private=allow_private,
                wait_ms=wait_ms,
                timeout_ms=timeout_ms,
                capture_screenshot=capture_screenshots,
            )
        finally:
            browser.close()

    baseline_violation_keys = {
        _violation_key(violation) for violation in baseline.violations
    }
    violations = [
        violation
        for violation in candidate.violations
        if _violation_key(violation) not in baseline_violation_keys
    ]
    baseline_failures = set(baseline.snapshot.failed_requests)
    blocked_uris = {
        violation.blocked_uri for violation in violations if violation.blocked_uri
    }
    for failure in candidate.snapshot.failed_requests:
        if failure in baseline_failures or failure in blocked_uris:
            continue
        violations.append(
            Violation(
                source="request",
                message=f"Request failed only with the candidate headers: {failure}",
                blocked_uri=failure,
            )
        )
    baseline_errors = set(baseline.snapshot.page_errors)
    for error in candidate.snapshot.page_errors:
        if error not in baseline_errors:
            violations.append(
                Violation(
                    source="page",
                    message=f"JavaScript error only with the candidate headers: {error}",
                )
            )

    violations = _deduplicate_violations(violations)
    recommendations = _recommendations(violations)
    passed = not violations
    duration_ms = round((time.perf_counter() - started) * 1000)

    return SimulationReport(
        url=url,
        candidate_headers=headers,
        started_at=started_at,
        duration_ms=duration_ms,
        baseline=baseline.snapshot,
        candidate=candidate.snapshot,
        violations=violations,
        recommendations=recommendations,
        passed=passed,
    )


class _PageResult:
    def __init__(self, snapshot: PageSnapshot, violations: list[Violation]) -> None:
        self.snapshot = snapshot
        self.violations = violations


def _load_page(
    browser: Browser,
    url: str,
    injected_headers: dict[str, str],
    *,
    allow_private: bool,
    wait_ms: int,
    timeout_ms: int,
    capture_screenshot: bool,
) -> _PageResult:
    context = browser.new_context(
        viewport={"width": 1365, "height": 900},
        accept_downloads=False,
    )
    page = context.new_page()
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []
    url_cache: dict[str, str | None] = {}

    page.on(
        "console",
        lambda message: (
            console_errors.append(message.text[:500])
            if message.type == "error"
            else None
        ),
    )
    page.on("pageerror", lambda error: page_errors.append(str(error)[:500]))
    page.on(
        "requestfailed",
        lambda request: failed_requests.append(request.url[:500]),
    )
    page.add_init_script(INIT_SCRIPT)

    def route_handler(route: Route) -> None:
        request_url = route.request.url
        parsed = urlsplit(request_url)
        if parsed.scheme not in {"http", "https"}:
            route.continue_()
            return
        try:
            if request_url not in url_cache:
                url_cache[request_url] = validate_url(
                    request_url,
                    allow_private=allow_private,
                )
        except ValueError:
            route.abort("blockedbyclient")
            return

        if not injected_headers:
            route.continue_()
            return

        try:
            response = route.fetch(max_redirects=0)
            existing = response.headers
            injected_lower = {name.lower() for name in injected_headers}
            if injected_lower.intersection(
                {"content-security-policy", "content-security-policy-report-only"}
            ):
                existing = {
                    name: value
                    for name, value in existing.items()
                    if name.lower()
                    not in {
                        "content-security-policy",
                        "content-security-policy-report-only",
                    }
                }
            merged = merge_headers(existing, injected_headers)
            route.fulfill(response=response, headers=merged)
        except PlaywrightError:
            route.abort()

    page.route("**/*", route_handler)

    response = None
    try:
        response = page.goto(
            url,
            wait_until="domcontentloaded",
            timeout=timeout_ms,
        )
        try:
            page.wait_for_load_state("networkidle", timeout=5000)
        except PlaywrightError:
            pass
        page.wait_for_timeout(wait_ms)
        title = page.title()
        text_length = page.evaluate(
            "document.body ? document.body.innerText.length : 0"
        )
        raw_violations = page.evaluate("window.__headerReplayViolations || []")
    except PlaywrightError as error:
        page_errors.append(str(error)[:500])
        title = ""
        text_length = 0
        raw_violations = []

    violations = _parse_violations(raw_violations, console_errors)
    screenshot = None
    if capture_screenshot:
        try:
            screenshot = base64.b64encode(page.screenshot(type="png")).decode()
        except PlaywrightError:
            screenshot = None

    snapshot = PageSnapshot(
        url=page.url,
        status=response.status if response is not None else None,
        title=title,
        headers=response.headers if response is not None else {},
        console_errors=console_errors[:100],
        page_errors=page_errors[:100],
        failed_requests=failed_requests[:100],
        text_length=text_length,
        screenshot_base64=screenshot,
    )
    context.close()
    return _PageResult(snapshot, violations)


def _parse_violations(
    raw_violations: list[dict[str, Any]],
    console_errors: list[str],
) -> list[Violation]:
    violations: list[Violation] = []
    for item in raw_violations:
        directive = str(item.get("directive") or "")
        blocked_uri = str(item.get("blocked_uri") or "")
        message = f"Blocked {blocked_uri or 'inline content'} by {directive or 'CSP'}"
        violations.append(
            Violation(
                source="csp",
                directive=directive or None,
                blocked_uri=blocked_uri or None,
                message=message,
            )
        )

    if violations:
        return violations

    for message in console_errors:
        if "Content Security Policy" not in message and "Refused to" not in message:
            continue
        directive = None
        blocked_uri = None
        directive_match = re.search(r'directive: "([^"]+)"', message)
        if directive_match:
            directive = directive_match.group(1).split()[0]
        uri_match = re.search(r"Refused to (?:load|connect to) [^']*'([^']+)'", message)
        if uri_match:
            blocked_uri = uri_match.group(1)
        elif "inline" in message:
            blocked_uri = "inline"
        violations.append(
            Violation(
                source="csp",
                directive=directive,
                blocked_uri=blocked_uri,
                message=message[:500],
            )
        )
    return violations


def _violation_key(violation: Violation) -> tuple[str, str | None, str | None, str]:
    return (
        violation.source,
        violation.directive,
        violation.blocked_uri,
        violation.message,
    )


def _deduplicate_violations(violations: list[Violation]) -> list[Violation]:
    result: list[Violation] = []
    seen: set[tuple[str, str | None, str | None, str]] = set()
    for violation in violations:
        key = _violation_key(violation)
        if key in seen:
            continue
        seen.add(key)
        result.append(violation)
    return result


def _recommendations(violations: list[Violation]) -> list[str]:
    recommendations: list[str] = []
    for violation in violations:
        directive = CSP_DIRECTIVES.get(
            violation.directive or "",
            violation.directive or "",
        )
        uri = violation.blocked_uri
        origin = origin_for(uri) if uri else None
        if directive and origin:
            hint = f"Add {origin} to {directive}"
            if directive == "script-src":
                hint += " (or use a nonce/hash for inline code)"
            recommendations.append(hint)
        elif directive in {"script-src", "style-src"} and (not uri or uri == "inline"):
            recommendations.append(
                f"Use a nonce or SHA-256 hash for inline {directive.split('-')[0]}; "
                "avoid 'unsafe-inline'."
            )
        elif directive == "frame-ancestors":
            recommendations.append(
                "Add the embedding origin to frame-ancestors, or keep 'none' "
                "if framing should stay blocked."
            )
        elif violation.source == "request":
            recommendations.append(
                f"Investigate the request that only failed with the candidate headers: {uri}"
            )
        else:
            recommendations.append(violation.message)
    return list(dict.fromkeys(recommendations))
