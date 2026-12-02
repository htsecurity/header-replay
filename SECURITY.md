# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories:
https://github.com/htsecurity/header-replay/security/advisories/new

Do not open a public issue for a vulnerability that could put users at risk.

## Safety model

`header-replay` is a defensive testing tool:

- Only HTTP and HTTPS URLs are accepted.
- Private, loopback, link-local, reserved, multicast and metadata addresses are
  blocked by default for the target and every subresource request.
- `--allow-private` is explicit and intended only for your own local app.
- The browser does not submit forms, log in, download files or crawl links.
- No telemetry or background network service is started.
- AI review is opt-in. It sends the candidate headers, violations and
  recommendations to the selected provider. Use Ollama for local-only review.

Only test sites and applications you own or have permission to assess.