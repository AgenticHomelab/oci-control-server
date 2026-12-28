"""Opt-in fail-closed outbound cron delivery guard for the Matrix adapter.

Rejects empty, oversized, blocked-fallback, raw-markup, internal-monologue, or
degenerate cron payloads BEFORE Matrix chunking/encryption so broken model
output never floods an encrypted room.
"""
from __future__ import annotations

import math
import re
from typing import Any

DEFAULT_MAX_BYTES = 12_000
MIN_MAX_BYTES = 500
MAX_MAX_BYTES = 65_536

_ROOM_RE = re.compile(r"^![^:]+:.+$")
_CRON_HEADER_RE = re.compile(
    r"^Cronjob Response:[^\n]*\n\(job_id:[^\n]*\)\n-+\n\n",
)
_CRON_FOOTER_RE = re.compile(
    r'\n\nTo stop or manage this job, send me a new message \(e\.g\. "stop reminder [^"]*"\)\.\s*$'
)
_FALLBACK_BANNER_RE = re.compile(
    r"(?im)^(?:⚠️\s*)?Provider fallback:\s*(.+)$"
)
_RAW_MARKUP_RE = re.compile(
    r"(?i)(?:</?(?:arg_key|arg_value|tool_call|tool_response|function_calls|invoke|think|thinking|reasoning)\b[^>]*>"
    r"|<function=[^>]+>"
    r"|</[\u200b\u200c\u200d\ufeff][^\s<>]{1,64}>)"
)
_TRUNCATED_FENCE_RE = re.compile(r"^\.\.\.\s*\n```")
_MONOLOGUE_START_RE = re.compile(
    r"^(?:Hmm\s*[—–-]|Wait,\s+let me\b|I'll implement\b|Let me check\b)",
    re.IGNORECASE,
)
_BENCHMARK_ARTIFACT_RE = re.compile(
    r"(?:Tool glossary for reading agents:"
    r"|This glossary entry was inserted here by a system"
    r"|Provide the SQL query only\."
    r"|(?:\[\d{1,3}%\]\s*[^\n]{0,40}){4,})"
)
_NUMERIC_SALAD_RE = re.compile(r"(?:\d+[.,:]){15,}")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_CYRILLIC_RE = re.compile(r"[\u0400-\u04ff]")

_ALLOWED_KEYS = frozenset({
    "enabled",
    "max_bytes",
    "room_ids",
    "cron_only",
    "blocked_fallback_models",
    "reject_degenerate_output",
})

_REPEAT_MIN_CHARS = 400
_REPEAT_WINDOW = 60
_REPEAT_MIN_COUNT = 5
_REPEAT_DOMINANCE = 0.5


def _validated_guard_config(raw: Any) -> dict[str, Any] | None:
    """Validate and copy ``matrix.cron_delivery_guard``; None means disabled."""
    if raw is None or raw == {}:
        return None
    if not isinstance(raw, dict):
        raise ValueError("Invalid matrix.cron_delivery_guard: mapping required")
    unknown = set(raw) - _ALLOWED_KEYS
    if unknown:
        raise ValueError(f"Invalid matrix.cron_delivery_guard: unknown keys {sorted(unknown)}")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ValueError("Invalid matrix.cron_delivery_guard: enabled must be a boolean")
    if not enabled:
        return None

    max_bytes = raw.get("max_bytes", DEFAULT_MAX_BYTES)
    if type(max_bytes) is not int or not (MIN_MAX_BYTES <= max_bytes <= MAX_MAX_BYTES):
        raise ValueError(
            f"Invalid matrix.cron_delivery_guard: max_bytes must be an integer in "
            f"{MIN_MAX_BYTES}..{MAX_MAX_BYTES}"
        )

    cron_only = raw.get("cron_only", True)
    if not isinstance(cron_only, bool):
        raise ValueError("Invalid matrix.cron_delivery_guard: cron_only must be a boolean")

    reject_degenerate = raw.get("reject_degenerate_output", True)
    if not isinstance(reject_degenerate, bool):
        raise ValueError(
            "Invalid matrix.cron_delivery_guard: reject_degenerate_output must be a boolean"
        )

    room_ids_raw = raw.get("room_ids")
    if room_ids_raw is None:
        room_ids: tuple[str, ...] = ()
    else:
        if not isinstance(room_ids_raw, list) or len(room_ids_raw) > 64:
            raise ValueError("Invalid matrix.cron_delivery_guard: room_ids must be a list of at most 64 room IDs")
        validated_rooms: list[str] = []
        for room in room_ids_raw:
            if not isinstance(room, str) or not _ROOM_RE.match(room):
                raise ValueError("Invalid matrix.cron_delivery_guard: malformed room_id")
            validated_rooms.append(room)
        room_ids = tuple(dict.fromkeys(validated_rooms))

    blocked_raw = raw.get("blocked_fallback_models")
    if blocked_raw is None:
        blocked_models: tuple[str, ...] = ()
    else:
        if not isinstance(blocked_raw, list) or len(blocked_raw) > 64:
            raise ValueError(
                "Invalid matrix.cron_delivery_guard: blocked_fallback_models must be a list of at most 64 models"
            )
        validated_models: list[str] = []
        for entry in blocked_raw:
            if not isinstance(entry, str) or not entry.strip() or len(entry) > 128:
                raise ValueError("Invalid matrix.cron_delivery_guard: malformed blocked_fallback_models entry")
            validated_models.append(entry.strip().lower())
        blocked_models = tuple(dict.fromkeys(validated_models))

    return {
        "enabled": True,
        "max_bytes": max_bytes,
        "room_ids": room_ids,
        "cron_only": cron_only,
        "blocked_fallback_models": blocked_models,
        "reject_degenerate_output": reject_degenerate,
    }


def _is_cron_payload(content: str) -> bool:
    if _CRON_HEADER_RE.match(content):
        return True
    first_line = content.lstrip().splitlines()[0] if content.strip() else ""
    return bool(_FALLBACK_BANNER_RE.match(first_line))


def _extract_cron_body(content: str) -> str:
    body = _CRON_HEADER_RE.sub("", content, count=1)
    body = _CRON_FOOTER_RE.sub("", body, count=1)
    return body


def _strip_leading_fallback_banners(text: str) -> str:
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        stripped = lines[idx].strip()
        if not stripped or _FALLBACK_BANNER_RE.match(stripped):
            idx += 1
            continue
        break
    return "\n".join(lines[idx:])


def _is_verbatim_repetition_loop(text: str) -> bool:
    n = len(text)
    if n < _REPEAT_MIN_CHARS:
        return False
    needed = max(_REPEAT_MIN_COUNT, math.ceil(n * _REPEAT_DOMINANCE / _REPEAT_WINDOW))
    counts: dict[str, int] = {}
    for i in range(n - _REPEAT_WINDOW + 1):
        window = text[i : i + _REPEAT_WINDOW]
        count = counts.get(window, 0) + 1
        if count >= needed:
            return True
        counts[window] = count
    return False


def validate_outbound_cron_delivery(chat_id: str, content: str, *, config: Any) -> str | None:
    """Return a sanitized rejection code if outbound delivery must fail closed, else None."""
    validated = _validated_guard_config(config)
    if validated is None:
        return None
    if not isinstance(content, str):
        return "invalid_payload"

    room_ids = validated["room_ids"]
    if room_ids and chat_id not in room_ids:
        return None

    if validated["cron_only"] and not _is_cron_payload(content):
        return None

    body = _extract_cron_body(content)
    if not body.strip():
        return "empty_body"

    blocked_models = validated["blocked_fallback_models"]
    if blocked_models:
        for match in _FALLBACK_BANNER_RE.finditer(content):
            banner_lower = match.group(1).lower()
            if any(model in banner_lower for model in blocked_models):
                return "blocked_fallback_model"

    if len(content.encode("utf-8")) > validated["max_bytes"]:
        return "payload_too_large"

    if not validated["reject_degenerate_output"]:
        return None

    effective = _strip_leading_fallback_banners(body).lstrip()
    if not effective:
        return "empty_body"

    if _RAW_MARKUP_RE.search(effective):
        return "raw_tool_or_reasoning_markup"

    if (
        _TRUNCATED_FENCE_RE.match(effective)
        or _MONOLOGUE_START_RE.match(effective)
        or _BENCHMARK_ARTIFACT_RE.search(effective)
    ):
        return "internal_monologue_leak"

    if _NUMERIC_SALAD_RE.search(effective):
        return "degenerate_numeric_salad"

    if _CJK_RE.search(effective) and _CYRILLIC_RE.search(effective):
        return "degenerate_mixed_script_corruption"

    if _is_verbatim_repetition_loop(effective):
        return "degenerate_repetition_loop"

    return None


def guard_outbound_matrix_message(chat_id: str, content: str, extra_config: Any) -> str | None:
    """Adapter entry point: return a sanitized error string when blocked, else None.

    Fails closed if ``matrix.cron_delivery_guard`` is present/enabled and
    malformed or raises an unexpected exception. Never echoes message content.
    """
    if not isinstance(extra_config, dict):
        return None
    raw_guard = extra_config.get("cron_delivery_guard")
    if raw_guard is None or raw_guard == {}:
        return None
    if isinstance(raw_guard, dict) and raw_guard.get("enabled") is False:
        return None
    try:
        reason = validate_outbound_cron_delivery(chat_id, content, config=raw_guard)
    except ValueError:
        return "Cron delivery guard blocked outbound message (invalid_config)"
    except Exception:
        return "Cron delivery guard blocked outbound message (guard_error)"
    if reason is not None:
        return f"Cron delivery guard blocked outbound message ({reason})"
    return None
