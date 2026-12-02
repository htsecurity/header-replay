# Run

## First time

```sh
uv sync
uv run playwright install chromium
cp .env.example .env   # optional, only for AI review
```

On Linux, use `uv run playwright install --with-deps chromium` if system
libraries are missing.

## CLI

```sh
uv run header-replay scan https://example.com
uv run header-replay simulate https://example.com --csp "default-src 'self'"
uv run header-replay simulate http://localhost:3000 --allow-private \
  --csp "default-src 'self'; script-src 'self'"
uv run header-replay models --provider ollama
```

## MCP server

```sh
uv run header-replay-mcp
```

The server speaks MCP over stdio. Register it with a client using:

```json
{
  "mcpServers": {
    "header-replay": {
      "command": "uv",
      "args": ["run", "--project", "/absolute/path/to/header-replay", "header-replay-mcp"]
    }
  }
}
```

## Checks

```sh
uv run ruff check .
uv run ruff format --check .
uv run pytest -q
```

## Build

```sh
uv build
```

The wheel and source archive are written to `dist/`.