# Decisions

- 2026-12-03: Simulate the deployed response in a real browser instead of
  grading header strings. The valuable signal is whether the page still works.
- 2026-12-03: Keep baseline and candidate in separate browser contexts so cache,
  service workers and HSTS state do not leak between runs.
- 2026-12-03: Replace both CSP header variants when a candidate CSP is injected,
  so the result reflects the candidate rather than a combination of old and new
  policies.
- 2026-12-03: Block private/special addresses by default for the target and
  subresources to reduce SSRF risk. Local testing requires explicit
  `--allow-private`.
- 2026-12-03: Keep AI review optional and send only the simulation report, not
  screenshots or page HTML. Ollama is tried before OpenRouter.
- 2026-12-03: Report only new issues relative to the baseline, so an existing
  broken resource does not make every candidate look bad.