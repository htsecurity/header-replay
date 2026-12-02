# Contributing

Thanks for helping make security headers safer to deploy.

## Development

1. Install [uv](https://docs.astral.sh/uv/).
2. Run `uv sync`.
3. Run `uv run playwright install chromium`.
4. Run `uv run pytest`, `uv run ruff check .` and
   `uv run ruff format --check .`.

## Adding a check or report feature

- Keep the baseline and candidate runs isolated.
- Never execute code from the target page outside the browser sandbox.
- Add tests with local HTTP servers, not external websites.
- Keep AI optional, structured and clearly separated from deterministic results.
- Do not claim a clean simulation proves a policy is safe.

## Pull requests

- Keep changes focused and include tests.
- Do not add telemetry or send page content to a third party by default.
- Do not include real secrets or private user data in fixtures.