from __future__ import annotations

import ipaddress
import re
import socket
from functools import lru_cache
from urllib.parse import urlsplit

from .models import HeaderInfo

HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

SECURITY_HEADERS: dict[str, HeaderInfo] = {
    info.name.lower(): info
    for info in [
        HeaderInfo(
            name="Content-Security-Policy",
            purpose="Controls which scripts, styles, frames and connections a page may use.",
            recommended="default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'",
            notes="Start in Report-Only mode and test the real browser impact before enforcing.",
        ),
        HeaderInfo(
            name="Strict-Transport-Security",
            purpose="Tells browsers to use HTTPS for future visits.",
            recommended="max-age=31536000; includeSubDomains",
            notes="Only meaningful over HTTPS. Preload has long-lived consequences.",
        ),
        HeaderInfo(
            name="X-Content-Type-Options",
            purpose="Stops MIME sniffing.",
            recommended="nosniff",
        ),
        HeaderInfo(
            name="Referrer-Policy",
            purpose="Limits how much URL information is sent to other sites.",
            recommended="strict-origin-when-cross-origin",
        ),
        HeaderInfo(
            name="Permissions-Policy",
            purpose="Disables browser features the page does not need.",
            recommended="camera=(), microphone=(), geolocation=()",
        ),
        HeaderInfo(
            name="Cross-Origin-Opener-Policy",
            purpose="Isolates the browsing context from cross-origin windows.",
            recommended="same-origin",
        ),
        HeaderInfo(
            name="Cross-Origin-Resource-Policy",
            purpose="Controls which sites may embed your resources.",
            recommended="same-origin",
        ),
        HeaderInfo(
            name="X-Frame-Options",
            purpose="Legacy clickjacking protection; CSP frame-ancestors is preferred.",
            recommended="DENY",
        ),
    ]
}


def validate_url(url: str, *, allow_private: bool = False) -> str:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("URL must start with http:// or https://")
    if not parsed.hostname:
        raise ValueError("URL must include a host")
    if parsed.username or parsed.password:
        raise ValueError("URL must not include credentials")

    if not allow_private:
        host = parsed.hostname
        if host.lower() == "localhost" or host.lower().endswith(".local"):
            raise ValueError(
                "Private/local hosts are blocked by default. "
                "Use --allow-private for your own local app."
            )
        try:
            addresses = _resolve_host(
                host, parsed.port or (443 if parsed.scheme == "https" else 80)
            )
        except OSError as error:
            raise ValueError(f"Could not resolve host {host}: {error}") from error
        if not addresses:
            raise ValueError(f"Could not resolve host {host}")
        for address in addresses:
            if not _is_public_address(address):
                raise ValueError(
                    f"Host {host} resolves to a private or special address "
                    f"({address}). Use --allow-private only for your own app."
                )
    return url


@lru_cache(maxsize=512)
def _resolve_host(host: str, port: int) -> tuple[str, ...]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return tuple(dict.fromkeys(info[4][0] for info in infos))


def _is_public_address(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def validate_headers(headers: dict[str, str]) -> dict[str, str]:
    if not headers:
        raise ValueError("At least one header is required")
    clean: dict[str, str] = {}
    for name, value in headers.items():
        name = name.strip()
        value = value.strip()
        if not HEADER_NAME_PATTERN.match(name):
            raise ValueError(f"Invalid header name: {name!r}")
        if "\r" in value or "\n" in value:
            raise ValueError(f"Header {name} contains a line break")
        clean[name] = value
    return clean


def parse_header_arguments(values: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for value in values:
        if ":" not in value:
            raise ValueError(f"Header must be 'Name: value': {value!r}")
        name, header_value = value.split(":", 1)
        headers[name.strip()] = header_value.strip()
    return validate_headers(headers)


def merge_headers(
    existing: dict[str, str],
    injected: dict[str, str],
) -> dict[str, str]:
    injected_lower = {name.lower(): name for name in injected}
    merged = {
        name: value
        for name, value in existing.items()
        if name.lower() not in injected_lower
    }
    merged.update(injected)
    return merged


def origin_for(uri: str) -> str | None:
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if port and port != default_port:
        return f"{parsed.scheme}://{host}:{port}"
    return f"{parsed.scheme}://{host}"
