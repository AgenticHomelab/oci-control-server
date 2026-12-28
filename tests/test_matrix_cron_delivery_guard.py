"""Offline tests for the opt-in Matrix outbound cron delivery guard module."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types

import pytest

ROOT = Path(__file__).resolve().parents[1]
MATRIX_DIR = ROOT / "ansible/roles/hermes/files/matrix"


def _load_guard_module():
    spec = importlib.util.spec_from_file_location(
        "hermes_matrix_cron_delivery_guard",
        MATRIX_DIR / "cron_delivery_guard.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_overlay_test_suite():
    guard_mod = _load_guard_module()
    # Provide a minimal synthetic package hierarchy so the overlay's own test
    # file executes unchanged in the public offline CI without Hermes installed.
    plugins_pkg = types.ModuleType("plugins")
    platforms_pkg = types.ModuleType("plugins.platforms")
    matrix_pkg = types.ModuleType("plugins.platforms.matrix")
    matrix_pkg.cron_delivery_guard = guard_mod
    saved = {
        name: sys.modules.get(name)
        for name in (
            "plugins",
            "plugins.platforms",
            "plugins.platforms.matrix",
            "plugins.platforms.matrix.cron_delivery_guard",
        )
    }
    sys.modules["plugins"] = plugins_pkg
    sys.modules["plugins.platforms"] = platforms_pkg
    sys.modules["plugins.platforms.matrix"] = matrix_pkg
    sys.modules["plugins.platforms.matrix.cron_delivery_guard"] = guard_mod
    try:
        spec = importlib.util.spec_from_file_location(
            "overlay_test_matrix_cron_delivery_guard",
            MATRIX_DIR / "test_matrix_cron_delivery_guard.py",
        )
        assert spec is not None and spec.loader is not None
        test_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(test_mod)
        return guard_mod, test_mod
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old


GUARD, OVERLAY_TESTS = _load_overlay_test_suite()

ROOM = "!alerts:example.invalid"
DEFAULT_GUARD = dict(OVERLAY_TESTS.DEFAULT_GUARD)


def test_overlay_cron_guard_smoke_and_regressions():
    OVERLAY_TESTS.test_legitimate_concise_finnish_alert_and_weekly_digest_pass()
    OVERLAY_TESTS.test_unconfigured_or_disabled_guard_allows_stock_behavior()
    OVERLAY_TESTS.test_interactive_chat_and_other_rooms_unaffected_when_scoped()
    OVERLAY_TESTS.test_rejects_empty_or_whitespace_only_cron_body()
    OVERLAY_TESTS.test_rejects_blocked_fallback_model_banner()
    OVERLAY_TESTS.test_allows_non_blocked_fallback_model()
    OVERLAY_TESTS.test_rejects_oversized_cron_dump()
    OVERLAY_TESTS.test_rejects_non_repeating_numeric_salad()
    OVERLAY_TESTS.test_rejects_mixed_script_cjk_cyrillic_corruption()
    OVERLAY_TESTS.test_rejects_verbatim_repetition_loop()


@pytest.mark.parametrize("leaked", [
    "Summary text</arg_value><arg_key>timeout_s</arg_key><arg_value>120</arg_value>",
    "<think>internal chain of thought</think>Final note",
    "Result payload </\u200bbeijing-time> trailing text",
    "<tool_call>{\"name\":\"terminal\"}</tool_call>",
])
def test_overlay_rejects_raw_markup(leaked):
    OVERLAY_TESTS.test_rejects_raw_tool_or_reasoning_markup(leaked)


@pytest.mark.parametrize("leaked", [
    "...\n```\n\nHmm — condition entries: for normal days I'll implement mapping.",
    "Hmm — let me inspect the schema before responding.",
    "[73%]→[73%] Tool glossary for reading agents: `example_sup` (supervisor... Provide the SQL query only.",
    "[77%] TEXT[77%],[77%]\n[77%]image_path[77%] TEXT[77%],[77%]\n[77%]level_required[77%] INTEGER[77%]\n[77%]created_at[77%] TIMESTAMP",
])
def test_overlay_rejects_internal_monologue_leaks(leaked):
    OVERLAY_TESTS.test_rejects_internal_monologue_and_benchmark_leaks(leaked)


def test_cron_only_false_guards_all_messages_in_scoped_room():
    cfg = {**DEFAULT_GUARD, "cron_only": False, "max_bytes": 1_000}
    assert GUARD.validate_outbound_cron_delivery(ROOM, "a" * 1_200, config=cfg) == "payload_too_large"
    assert GUARD.validate_outbound_cron_delivery("!other:example.invalid", "a" * 1_200, config=cfg) is None


def test_guard_rejects_non_string_payload_and_mutated_config_copy():
    cfg = dict(DEFAULT_GUARD)
    cfg["room_ids"] = [ROOM]
    assert GUARD.validate_outbound_cron_delivery(ROOM, None, config=cfg) == "invalid_payload"
    validated = GUARD._validated_guard_config(cfg)
    cfg["room_ids"].append("!attacker:example.invalid")
    assert validated["room_ids"] == (ROOM,)


def test_adapter_patch_hooks_both_live_and_standalone_send():
    patch = (MATRIX_DIR / "adapter-v1.0.7.patch").read_text()
    assert "+        if self.config.extra.get(\"cron_delivery_guard\") is not None:" in patch
    assert "+            guard_error = guard_outbound_matrix_message(chat_id, content, self.config.extra)" in patch
    assert "+                return SendResult(success=False, error=guard_error)" in patch
    assert "+    if extra.get(\"cron_delivery_guard\") is not None:" in patch
    assert "+        guard_error = guard_outbound_matrix_message(chat_id, message, extra)" in patch
    assert "+            return send_error(guard_error)" in patch
