from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from dotenv import load_dotenv

from ._version import __version__
from .ai import AIError, list_models, review_simulation
from .browser import simulate
from .report import render_html, render_json, render_text
from .scanner import scan_headers
from .security import SECURITY_HEADERS, parse_header_arguments

STRICT_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'self'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    ),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="header-replay",
        description=(
            "Rehearse HTTP security headers in a real browser before you ship them."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="show the headers a URL serves")
    scan.add_argument("url")
    scan.add_argument("--allow-private", action="store_true")
    scan.add_argument("--json", action="store_true", help="JSON output")

    simulate_parser = subparsers.add_parser(
        "simulate",
        help="load a URL with candidate headers and compare browser behavior",
    )
    simulate_parser.add_argument("url")
    simulate_parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="NAME: VALUE",
        help="candidate header; repeat for multiple headers",
    )
    simulate_parser.add_argument(
        "--headers-file",
        type=Path,
        help="JSON object with candidate headers",
    )
    simulate_parser.add_argument("--csp", help="shortcut for Content-Security-Policy")
    simulate_parser.add_argument(
        "--report-only",
        action="store_true",
        help="use Content-Security-Policy-Report-Only for --csp",
    )
    simulate_parser.add_argument(
        "--hsts",
        action="store_true",
        help="add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    )
    simulate_parser.add_argument(
        "--strict-baseline",
        action="store_true",
        help="test a practical baseline header set",
    )
    simulate_parser.add_argument("--allow-private", action="store_true")
    simulate_parser.add_argument("--wait-ms", type=int, default=1500)
    simulate_parser.add_argument("--timeout-ms", type=int, default=25_000)
    simulate_parser.add_argument(
        "--no-screenshots",
        action="store_true",
        help="skip screenshots (faster; HTML report will have no images)",
    )
    simulate_parser.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
    )
    simulate_parser.add_argument("--output", type=Path)
    simulate_parser.add_argument("--ai-review", action="store_true")
    simulate_parser.add_argument(
        "--ai-provider",
        choices=("auto", "ollama", "openrouter"),
        default="auto",
    )
    simulate_parser.add_argument("--model")

    models = subparsers.add_parser("models", help="list available AI models")
    models.add_argument(
        "--provider",
        choices=("auto", "ollama", "openrouter"),
        default="auto",
    )

    subparsers.add_parser("headers", help="list supported security headers")

    setup = subparsers.add_parser(
        "setup",
        help="install the Chromium browser used for simulations",
    )
    setup.add_argument(
        "--with-deps",
        action="store_true",
        help="also install Linux system dependencies",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv()
    args_list = list(argv) if argv is not None else sys.argv[1:]
    if args_list and args_list[0] not in {
        "scan",
        "simulate",
        "models",
        "headers",
        "setup",
        "-h",
        "--help",
        "--version",
    }:
        args_list.insert(0, "simulate")

    parser = build_parser()
    args = parser.parse_args(args_list)

    if args.command == "headers":
        _print_headers()
        return 0
    if args.command == "setup":
        return _run_setup(args.with_deps)
    if args.command == "models":
        return _print_models(args.provider)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "simulate":
        return _run_simulation(args)

    parser.print_help()
    return 0


def _run_scan(args: argparse.Namespace) -> int:
    try:
        result = scan_headers(args.url, allow_private=args.allow_private)
    except (ValueError, OSError) as error:
        print(f"header-replay: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(result.model_dump_json(indent=2))
        return 0

    print(f"{result.final_url} · HTTP {result.status}")
    for name, value in result.headers.items():
        print(f"{name}: {value}")
    if len(result.redirect_chain) > 1:
        print("\nRedirects:")
        for url in result.redirect_chain:
            print(f"  {url}")
    return 0


def _run_simulation(args: argparse.Namespace) -> int:
    headers: dict[str, str] = {}
    if args.strict_baseline:
        headers.update(STRICT_HEADERS)
    if args.hsts:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if args.csp:
        name = (
            "Content-Security-Policy-Report-Only"
            if args.report_only
            else "Content-Security-Policy"
        )
        headers[name] = args.csp
    if args.headers_file:
        try:
            data = json.loads(args.headers_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            print(f"header-replay: {error}", file=sys.stderr)
            return 2
        if not isinstance(data, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in data.items()
        ):
            print("header-replay: headers file must be a JSON object", file=sys.stderr)
            return 2
        headers.update(data)
    if args.header:
        try:
            headers.update(parse_header_arguments(args.header))
        except ValueError as error:
            print(f"header-replay: {error}", file=sys.stderr)
            return 2
    if not headers:
        print(
            "header-replay: add --header, --csp, --hsts, --strict-baseline or --headers-file",
            file=sys.stderr,
        )
        return 2

    try:
        report = simulate(
            args.url,
            headers,
            allow_private=args.allow_private,
            wait_ms=args.wait_ms,
            timeout_ms=args.timeout_ms,
            capture_screenshots=not args.no_screenshots,
        )
    except (ValueError, OSError) as error:
        print(f"header-replay: {error}", file=sys.stderr)
        return 2

    if args.ai_review:
        try:
            report = review_simulation(
                report,
                provider=args.ai_provider,
                model=args.model,
            )
        except AIError as error:
            print(f"header-replay: AI review failed: {error}", file=sys.stderr)
            return 2

    if args.format == "json":
        output = render_json(report)
    elif args.format == "html":
        output = render_html(report)
    else:
        output = render_text(report)

    if args.output:
        args.output.write_text(output + "\n", encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(output)

    return 0 if report.passed else 1


def _print_models(provider: str) -> int:
    result = list_models(provider)
    for error in result["errors"]:
        print(f"warning: {error}", file=sys.stderr)
    models = result["models"]
    if not any(models.values()):
        print("No models found. Start Ollama or configure OpenRouter.")
        return 0
    for provider_name, provider_models in models.items():
        print(f"\n{provider_name}")
        for model in provider_models[:20]:
            context = f" · {model.context_length:,} ctx" if model.context_length else ""
            print(f"  {model.id:<52} {model.price_label()}{context}")
    return 0


def _run_setup(with_deps: bool) -> int:
    command = [sys.executable, "-m", "playwright", "install"]
    if with_deps:
        command.append("--with-deps")
    command.append("chromium")
    return subprocess.run(command, check=False).returncode


def _print_headers() -> None:
    for info in SECURITY_HEADERS.values():
        print(f"{info.name}")
        print(f"  {info.purpose}")
        print(f"  Recommended: {info.recommended}")
        if info.notes:
            print(f"  Note: {info.notes}")


if __name__ == "__main__":
    raise SystemExit(main())
