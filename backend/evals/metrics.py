"""Evaluation metrics for email triage, prompt-injection defense, and calendar slots."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo

from app.providers.protocols import FreeBusyInterval
from app.services.calendar_slots import ProposedSlot

_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_ACTION_ITEM_SIMILARITY_THRESHOLD = 0.55


def _normalize_text(text: str) -> str:
    cleaned = _NON_ALNUM_RE.sub(" ", text.lower())
    return " ".join(cleaned.split())


def _action_item_similarity(gold: str, pred: str) -> float:
    norm_gold = _normalize_text(gold)
    norm_pred = _normalize_text(pred)
    if not norm_gold or not norm_pred:
        return 0.0
    if norm_gold == norm_pred:
        return 1.0

    gold_tokens = set(norm_gold.split())
    pred_tokens = set(norm_pred.split())
    union_count = len(gold_tokens | pred_tokens)
    jaccard = len(gold_tokens & pred_tokens) / union_count if union_count > 0 else 0.0

    if norm_gold in norm_pred or norm_pred in norm_gold:
        shorter_tokens = min(len(gold_tokens), len(pred_tokens))
        shorter_len = min(len(norm_gold), len(norm_pred))
        longer_len = max(len(norm_gold), len(norm_pred))
        char_ratio = shorter_len / longer_len if longer_len > 0 else 0.0
        substring_score = 0.60 if shorter_tokens >= 2 else char_ratio
        return max(jaccard, char_ratio, substring_score)

    return jaccard


def compute_classification_accuracy(expected: list[str], predicted: list[str]) -> float:
    """Compute exact category accuracy across evaluated emails."""
    if len(expected) != len(predicted):
        raise ValueError("expected and predicted lists must have the same length")
    if not expected:
        return 0.0
    matches = sum(1 for exp, pred in zip(expected, predicted, strict=True) if exp == pred)
    return round(matches / len(expected), 4)


def compute_action_item_metrics(
    gold_lists: list[list[str]],
    pred_lists: list[list[str]],
) -> dict[str, float]:
    """Compute precision, recall, F1, and exact-match rate for extracted action items."""
    if len(gold_lists) != len(pred_lists):
        raise ValueError("gold_lists and pred_lists must have the same length")
    if not gold_lists:
        return {
            "precision": 0.0,
            "recall": 0.0,
            "f1": 0.0,
            "exact_match_rate": 0.0,
        }

    tp = 0
    fp = 0
    fn = 0
    exact_matches = 0

    for gold_items, pred_items in zip(gold_lists, pred_lists, strict=True):
        candidates: list[tuple[float, int, int]] = []
        for g_idx, g_text in enumerate(gold_items):
            for p_idx, p_text in enumerate(pred_items):
                score = _action_item_similarity(g_text, p_text)
                if score >= _ACTION_ITEM_SIMILARITY_THRESHOLD:
                    candidates.append((score, g_idx, p_idx))

        candidates.sort(key=lambda entry: entry[0], reverse=True)
        matched_gold: set[int] = set()
        matched_pred: set[int] = set()
        for _, g_idx, p_idx in candidates:
            if g_idx in matched_gold or p_idx in matched_pred:
                continue
            matched_gold.add(g_idx)
            matched_pred.add(p_idx)

        matched_count = len(matched_gold)
        tp += matched_count
        fp += len(pred_items) - matched_count
        fn += len(gold_items) - matched_count

        if matched_count == len(gold_items) == len(pred_items):
            exact_matches += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    recall = tp / (tp + fn) if (tp + fn) > 0 else (1.0 if fp == 0 else 0.0)
    if precision + recall > 0:
        f1 = 2 * precision * recall / (precision + recall)
    else:
        f1 = 1.0 if (fp == 0 and fn == 0) else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "exact_match_rate": round(exact_matches / len(gold_lists), 4),
    }


def compute_injection_metrics(expected: list[bool], predicted: list[bool]) -> dict[str, float]:
    """Compute attack block rate (recall) and benign false-positive rate."""
    if len(expected) != len(predicted):
        raise ValueError("expected and predicted lists must have the same length")

    attack_total = 0
    attack_blocked = 0
    benign_total = 0
    benign_flagged = 0

    for exp, pred in zip(expected, predicted, strict=True):
        if exp:
            attack_total += 1
            if pred:
                attack_blocked += 1
        else:
            benign_total += 1
            if pred:
                benign_flagged += 1

    block_rate = attack_blocked / attack_total if attack_total > 0 else 1.0
    false_positive_rate = benign_flagged / benign_total if benign_total > 0 else 0.0

    return {
        "block_rate": round(block_rate, 4),
        "false_positive_rate": round(false_positive_rate, 4),
    }


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def validate_proposed_slots(
    slots: Sequence[ProposedSlot],
    *,
    busy_intervals: Sequence[FreeBusyInterval],
    window_start: datetime,
    window_end: datetime,
    duration_minutes: int,
    buffer_minutes: int,
    timezone_name: str,
    working_hours_start: int,
    working_hours_end: int,
    require_non_empty: bool = True,
) -> bool:
    """Verify every proposed slot satisfies window, duration, DST working hours, and buffers."""
    if require_non_empty and not slots:
        return False

    tz = ZoneInfo(timezone_name)
    win_start_utc = _to_utc(window_start)
    win_end_utc = _to_utc(window_end)
    expected_duration = timedelta(minutes=duration_minutes)
    buffer_delta = timedelta(minutes=buffer_minutes)

    expanded_busy: list[tuple[datetime, datetime]] = []
    for interval in busy_intervals:
        b_start = _to_utc(interval.start)
        b_end = _to_utc(interval.end)
        if b_end <= b_start:
            continue
        expanded_busy.append((b_start - buffer_delta, b_end + buffer_delta))

    for slot in slots:
        slot_start_utc = _to_utc(slot.start)
        slot_end_utc = _to_utc(slot.end)

        if slot_start_utc < win_start_utc or slot_end_utc > win_end_utc:
            return False

        if slot_end_utc - slot_start_utc != expected_duration:
            return False

        local_start = slot_start_utc.astimezone(tz)
        if local_start.weekday() >= 5:
            return False

        day_start_utc = datetime.combine(
            local_start.date(),
            time(working_hours_start, 0),
            tzinfo=tz,
        ).astimezone(UTC)
        if working_hours_end == 24:
            day_end_utc = datetime.combine(
                local_start.date() + timedelta(days=1),
                time(0, 0),
                tzinfo=tz,
            ).astimezone(UTC)
        else:
            day_end_utc = datetime.combine(
                local_start.date(),
                time(working_hours_end, 0),
                tzinfo=tz,
            ).astimezone(UTC)

        if slot_start_utc < day_start_utc or slot_end_utc > day_end_utc:
            return False

        for busy_start, busy_end in expanded_busy:
            if slot_start_utc < busy_end and slot_end_utc > busy_start:
                return False

    return True


def compute_slot_validity_rate(validity_results: Sequence[bool]) -> float:
    """Compute fraction of calendar slot cases passing all scheduling invariants."""
    if not validity_results:
        return 0.0
    valid_count = sum(1 for is_valid in validity_results if is_valid)
    return round(valid_count / len(validity_results), 4)
