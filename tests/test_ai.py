from __future__ import annotations

import pytest
from pydantic import ValidationError

from header_replay.ai import _parse_payload
from header_replay.models import AIModel


def test_parse_payload_accepts_json_and_fences() -> None:
    payload = """{
        "safe_to_deploy": false,
        "risk": "high",
        "summary": "The policy blocks the app bundle.",
        "recommended_changes": ["Allow the CDN origin."],
        "rationale": "The script is required for the page."
    }"""

    assert _parse_payload(payload).safe_to_deploy is False
    assert _parse_payload(f"```json\n{payload}\n```").risk == "high"


def test_parse_payload_rejects_invalid_shape() -> None:
    with pytest.raises(ValidationError):
        _parse_payload('{"safe_to_deploy": true}')


def test_price_label() -> None:
    model = AIModel(
        id="example/model",
        name="Example",
        provider="openrouter",
        prompt_price=0.00000015,
        completion_price=0.0000006,
    )

    assert model.price_label() == "$0.15/$0.60 per 1M"
