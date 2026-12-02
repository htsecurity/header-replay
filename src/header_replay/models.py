from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["error", "warning", "info"]
Risk = Literal["low", "medium", "high"]


class HeaderInfo(BaseModel):
    name: str
    purpose: str
    recommended: str
    notes: str = ""


class Violation(BaseModel):
    source: Literal["csp", "request", "page", "console"]
    message: str
    directive: str | None = None
    blocked_uri: str | None = None
    severity: Severity = "error"


class PageSnapshot(BaseModel):
    url: str
    status: int | None = None
    title: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    console_errors: list[str] = Field(default_factory=list)
    page_errors: list[str] = Field(default_factory=list)
    failed_requests: list[str] = Field(default_factory=list)
    text_length: int = 0
    screenshot_base64: str | None = None


class AIReview(BaseModel):
    safe_to_deploy: bool
    risk: Risk
    summary: str
    recommended_changes: list[str] = Field(default_factory=list)
    rationale: str
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0


class AIReviewPayload(BaseModel):
    safe_to_deploy: bool
    risk: Risk
    summary: str
    recommended_changes: list[str] = Field(default_factory=list)
    rationale: str


class SimulationReport(BaseModel):
    url: str
    candidate_headers: dict[str, str]
    started_at: str
    duration_ms: int
    baseline: PageSnapshot
    candidate: PageSnapshot
    violations: list[Violation] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    passed: bool = False
    ai_review: AIReview | None = None


class ScanResult(BaseModel):
    url: str
    final_url: str
    status: int | None
    headers: dict[str, str]
    redirect_chain: list[str] = Field(default_factory=list)


class AIModel(BaseModel):
    id: str
    name: str
    provider: Literal["ollama", "openrouter"]
    prompt_price: float | None = None
    completion_price: float | None = None
    context_length: int | None = None

    def price_label(self) -> str:
        if self.provider == "ollama":
            return "local"
        if self.prompt_price is None or self.completion_price is None:
            return "unknown"
        return (
            f"${self.prompt_price * 1_000_000:.2f}/"
            f"${self.completion_price * 1_000_000:.2f} per 1M"
        )
