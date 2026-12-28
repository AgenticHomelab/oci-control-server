"""Unit tests for the opt-in fail-closed Matrix outbound cron delivery guard."""
from __future__ import annotations

import pytest

from plugins.platforms.matrix.cron_delivery_guard import (
    guard_outbound_matrix_message,
    validate_outbound_cron_delivery,
)

ROOM = "!alerts:example.invalid"
OTHER_ROOM = "!chat:example.invalid"

DEFAULT_GUARD = {
    "enabled": True,
    "max_bytes": 12_000,
    "room_ids": [ROOM],
    "cron_only": True,
    "blocked_fallback_models": ["provider/broken-model", "broken-model"],
    "reject_degenerate_output": True,
}


def _wrap_cron(body: str, job_name: str = "sample-daily-check", job_id: str = "abc123456789") -> str:
    return (
        f"Cronjob Response: {job_name}\n"
        f"(job_id: {job_id})\n"
        "-------------\n\n"
        f"{body}\n\n"
        f'To stop or manage this job, send me a new message (e.g. "stop reminder {job_name}").'
    )


def test_legitimate_concise_finnish_alert_and_weekly_digest_pass():
    alert = _wrap_cron(
        "**Varoitus — tallennustilan tarkistus**\n\n"
        "- Solmu `node-01` (v1.37.4) raportoi 82.4% käytön (824.0 GB / 1000 GB) klo 2026-12-27T07:00:00+02:00.\n"
        "- Muut tarkistukset: 3/3 Ready, 0 hälytystä.\n"
        "- Seuraava toimenpide: tarkista varmuuskopioiden säilytysaika."
    )
    assert validate_outbound_cron_delivery(ROOM, alert, config=DEFAULT_GUARD) is None
    assert guard_outbound_matrix_message(ROOM, alert, {"cron_delivery_guard": DEFAULT_GUARD}) is None


def test_unconfigured_or_disabled_guard_allows_stock_behavior():
    oversized = _wrap_cron("x" * 80_000)
    for extra in (None, {}, {"cron_delivery_guard": None}, {"cron_delivery_guard": {}},
                  {"cron_delivery_guard": {"enabled": False}}):
        assert guard_outbound_matrix_message(ROOM, oversized, extra) is None


def test_interactive_chat_and_other_rooms_unaffected_when_scoped():
    # Interactive non-cron message in guarded room passes when cron_only=True.
    assert validate_outbound_cron_delivery(ROOM, "x" * 20_000, config=DEFAULT_GUARD) is None
    # Cron message to a room outside room_ids passes when room_ids is scoped.
    assert validate_outbound_cron_delivery(OTHER_ROOM, _wrap_cron("x" * 20_000), config=DEFAULT_GUARD) is None


def test_rejects_empty_or_whitespace_only_cron_body():
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron("   \n\t "), config=DEFAULT_GUARD) == "empty_body"
    banner_only = _wrap_cron("⚠️ Provider fallback: primary/model-a unavailable; using backup/model-b for this response.")
    assert validate_outbound_cron_delivery(ROOM, banner_only, config=DEFAULT_GUARD) == "empty_body"


def test_rejects_blocked_fallback_model_banner():
    msg = _wrap_cron(
        "⚠️ Provider fallback: primary/model-a unavailable; using provider/broken-model for this response.\n\n"
        "Lyhyt tilanneraportti."
    )
    assert validate_outbound_cron_delivery(ROOM, msg, config=DEFAULT_GUARD) == "blocked_fallback_model"
    # Unwrapped cron message starting with fallback banner is also detected as cron.
    unwrapped = (
        "⚠️ Provider fallback: primary/model-a unavailable; using provider/broken-model for this response.\n\n"
        "Lyhyt tilanneraportti."
    )
    assert validate_outbound_cron_delivery(ROOM, unwrapped, config=DEFAULT_GUARD) == "blocked_fallback_model"


def test_allows_non_blocked_fallback_model():
    msg = _wrap_cron(
        "⚠️ Provider fallback: primary/model-a unavailable; using backup/good-model for this response.\n\n"
        "Lyhyt tilanneraportti."
    )
    assert validate_outbound_cron_delivery(ROOM, msg, config=DEFAULT_GUARD) is None


def test_rejects_oversized_cron_dump():
    huge = _wrap_cron("Normal sentence. " * 1000)
    assert validate_outbound_cron_delivery(ROOM, huge, config=DEFAULT_GUARD) == "payload_too_large"


@pytest.mark.parametrize("leaked", [
    "Summary text</arg_value><arg_key>timeout_s</arg_key><arg_value>120</arg_value>",
    "<think>internal chain of thought</think>Final note",
    "Result payload </\u200bbeijing-time> trailing text",
    "<tool_call>{\"name\":\"terminal\"}</tool_call>",
])
def test_rejects_raw_tool_or_reasoning_markup(leaked):
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron(leaked), config=DEFAULT_GUARD) == "raw_tool_or_reasoning_markup"


@pytest.mark.parametrize("leaked", [
    "...\n```\n\nHmm — condition entries: for normal days I'll implement mapping.",
    "Hmm — let me inspect the schema before responding.",
    "[73%]→[73%] Tool glossary for reading agents: `example_sup` (supervisor... Provide the SQL query only.",
    "[77%] TEXT[77%],[77%]\n[77%]image_path[77%] TEXT[77%],[77%]\n[77%]level_required[77%] INTEGER[77%]\n[77%]created_at[77%] TIMESTAMP",
])
def test_rejects_internal_monologue_and_benchmark_leaks(leaked):
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron(leaked), config=DEFAULT_GUARD) == "internal_monologue_leak"


def test_rejects_non_repeating_numeric_salad():
    salad = (
        "Status check:\n"
        "30.09256.12.54.21.25.77.3.71.0.32.3.34.04.08.98.29.12.92,10.32.34.05.07.61.8.66.01.2.72.0.03.31.26.55"
    )
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron(salad), config=DEFAULT_GUARD) == "degenerate_numeric_salad"


def test_rejects_mixed_script_cjk_cyrillic_corruption():
    garbled = "Status 列表已化为 NULL црватье стак4 output"
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron(garbled), config=DEFAULT_GUARD) == "degenerate_mixed_script_corruption"


def test_rejects_verbatim_repetition_loop():
    loop = ("Repeating status fragment without making forward progress!! " * 12).strip()
    assert validate_outbound_cron_delivery(ROOM, _wrap_cron(loop), config=DEFAULT_GUARD) == "degenerate_repetition_loop"


@pytest.mark.parametrize("bad_guard", [
    "enabled",
    {"enabled": "yes"},
    {"enabled": True, "unknown_key": 1},
    {"enabled": True, "max_bytes": 10},
    {"enabled": True, "max_bytes": 100_000},
    {"enabled": True, "max_bytes": True},
    {"enabled": True, "room_ids": ["#alias:example.invalid"]},
    {"enabled": True, "room_ids": ["*"]},
    {"enabled": True, "blocked_fallback_models": [""]},
    {"enabled": True, "cron_only": "true"},
    {"enabled": True, "reject_degenerate_output": "true"},
])
def test_malformed_guard_config_fails_closed_without_leaking_payload(bad_guard):
    body_sentinel = "OPAQUE_BODY_SENTINEL"
    err = guard_outbound_matrix_message(
        ROOM,
        _wrap_cron(body_sentinel),
        {"cron_delivery_guard": bad_guard},
    )
    assert err == "Cron delivery guard blocked outbound message (invalid_config)"
    assert body_sentinel not in err
