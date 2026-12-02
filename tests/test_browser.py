from __future__ import annotations

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from header_replay.browser import simulate


def _start_server(
    handler: type[BaseHTTPRequestHandler],
) -> tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


@pytest.fixture
def demo_site() -> Iterator[tuple[str, int]]:
    cdn_port = 0

    class AppHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = f"""<!doctype html>
<html><head><title>Header Replay Test</title>
<link rel="stylesheet" href="http://127.0.0.1:{cdn_port}/style.css">
</head><body><h1>Test</h1>
<script>document.body.dataset.inline = "ran";</script>
<script src="http://127.0.0.1:{cdn_port}/app.js"></script>
</body></html>""".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    class CdnHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.endswith(".js"):
                body = b"document.body.dataset.external = 'ran';"
                content_type = "application/javascript"
            else:
                body = b"body { font-family: sans-serif; }"
                content_type = "text/css"
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    cdn, cdn_port = _start_server(CdnHandler)
    app, app_port = _start_server(AppHandler)
    try:
        yield f"http://127.0.0.1:{app_port}", cdn_port
    finally:
        app.shutdown()
        cdn.shutdown()
        app.server_close()
        cdn.server_close()


def test_csp_simulation_reports_blocked_resources(
    demo_site: tuple[str, int],
) -> None:
    url, cdn_port = demo_site

    report = simulate(
        url,
        {"Content-Security-Policy": "default-src 'self'; script-src 'self'"},
        allow_private=True,
        wait_ms=100,
        capture_screenshots=False,
    )

    assert not report.passed
    assert any(violation.blocked_uri == "inline" for violation in report.violations)
    assert any(
        violation.blocked_uri and str(cdn_port) in violation.blocked_uri
        for violation in report.violations
    )
    assert any(
        f"http://127.0.0.1:{cdn_port}" in recommendation
        for recommendation in report.recommendations
    )


def test_safe_header_passes(
    demo_site: tuple[str, int],
) -> None:
    url, _ = demo_site

    report = simulate(
        url,
        {"X-Content-Type-Options": "nosniff"},
        allow_private=True,
        wait_ms=100,
        capture_screenshots=False,
    )

    assert report.passed
    assert report.violations == []
