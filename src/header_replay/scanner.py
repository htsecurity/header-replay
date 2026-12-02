from __future__ import annotations

from urllib.parse import urljoin

import httpx

from .models import ScanResult
from .security import validate_url

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def scan_headers(
    url: str,
    *,
    allow_private: bool = False,
    timeout: float = 15.0,
    max_redirects: int = 5,
) -> ScanResult:
    current = validate_url(url, allow_private=allow_private)
    chain = [current]
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (compatible; header-replay/0.1; "
            "+https://github.com/htsecurity/header-replay)"
        )
    }

    with httpx.Client(
        follow_redirects=False,
        timeout=timeout,
        headers=headers,
    ) as client:
        for _ in range(max_redirects + 1):
            with client.stream("GET", current) as response:
                if response.status_code not in REDIRECT_STATUSES:
                    return ScanResult(
                        url=url,
                        final_url=current,
                        status=response.status_code,
                        headers=dict(response.headers),
                        redirect_chain=chain,
                    )
                location = response.headers.get("location")
                if not location:
                    return ScanResult(
                        url=url,
                        final_url=current,
                        status=response.status_code,
                        headers=dict(response.headers),
                        redirect_chain=chain,
                    )
                next_url = urljoin(current, location)
                current = validate_url(next_url, allow_private=allow_private)
                chain.append(current)

    raise ValueError(f"Too many redirects (more than {max_redirects})")
