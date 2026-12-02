from __future__ import annotations

from typing import Any

from dotenv import load_dotenv
from mcp.server import MCPServer

from ._version import __version__
from .ai import AIError, list_models, review_simulation
from .browser import simulate
from .models import SimulationReport
from .report import report_to_dict
from .scanner import scan_headers
from .security import SECURITY_HEADERS

mcp = MCPServer(
    "header-replay",
    version=__version__,
    instructions=(
        "Rehearse HTTP security headers in a real headless browser. "
        "Use simulate_headers to compare a candidate policy with the live page. "
        "Private and local URLs are blocked unless allow_private is explicitly true. "
        "AI review is optional and uses Ollama first, then OpenRouter."
    ),
)


@mcp.tool()
def scan(url: str, allow_private: bool = False) -> dict[str, Any]:
    """Fetch a URL and return its current response headers. Read-only."""
    try:
        return {
            "ok": True,
            **scan_headers(url, allow_private=allow_private).model_dump(mode="json"),
        }
    except (ValueError, OSError) as error:
        return {"ok": False, "error": str(error)}


@mcp.tool()
def simulate_headers(
    url: str,
    headers: dict[str, str],
    allow_private: bool = False,
    wait_ms: int = 1000,
    include_screenshots: bool = False,
) -> dict[str, Any]:
    """Load a URL in Chromium with candidate headers and report browser breakage.

    Private/local URLs are blocked unless allow_private is true. Only the exact
    URL is tested; this is not a crawler.
    """
    try:
        report = simulate(
            url,
            headers,
            allow_private=allow_private,
            wait_ms=wait_ms,
            capture_screenshots=include_screenshots,
        )
    except (ValueError, OSError) as error:
        return {"ok": False, "error": str(error)}
    return {
        "ok": True,
        **report_to_dict(report, include_screenshots=include_screenshots),
    }


@mcp.tool()
def review(
    report: dict[str, Any],
    provider: str = "auto",
    model: str | None = None,
) -> dict[str, Any]:
    """Ask a real LLM to review a simulation report.

    The report is sent to the selected provider. Use provider=ollama to keep it
    on this machine.
    """
    try:
        parsed = SimulationReport.model_validate(report)
        reviewed = review_simulation(parsed, provider=provider, model=model)
    except (ValueError, AIError) as error:
        return {"ok": False, "error": str(error)}
    return {
        "ok": True,
        "review": reviewed.ai_review.model_dump(mode="json")
        if reviewed.ai_review
        else None,
    }


@mcp.tool()
def security_headers() -> dict[str, Any]:
    """List supported security headers and recommended starting values."""
    return {
        "ok": True,
        "headers": [info.model_dump(mode="json") for info in SECURITY_HEADERS.values()],
    }


@mcp.tool()
def models(provider: str = "auto") -> dict[str, Any]:
    """List local Ollama models and live OpenRouter models with prices."""
    result = list_models(provider)
    return {
        "ok": True,
        "models": {
            name: [model.model_dump(mode="json") for model in items]
            for name, items in result["models"].items()
        },
        "errors": result["errors"],
    }


def main() -> None:
    load_dotenv()
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
