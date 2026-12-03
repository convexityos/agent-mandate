"""Circuit breakers for autonomous spend protection (spec section 10.4).

Implements velocity anomaly detection (median baseline), burn-rate alerting,
task spending ceiling, novel-merchant detection, and principal global kill.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional

from .store import SqliteTx

BreakerSeverity = Literal["alert", "block"]


@dataclass(frozen=True)
class BreakerVerdict:
    name: str
    severity: BreakerSeverity
    detail: str


@dataclass(frozen=True)
class BreakerConfig:
    velocity_multiple: int = 10
    velocity_window_seconds: int = 3600
    velocity_baseline_windows: int = 24
    velocity_min_samples: int = 6
    burn_rate_warn_seconds: int = 900
    task_ceiling_scaled: Optional[int] = None
    novel_merchant: Literal["alert", "block", "off"] = "alert"


DEFAULT_BREAKERS = BreakerConfig()


@dataclass(frozen=True)
class BreakerInput:
    root: str
    host: str
    task_id: Optional[str]
    amount_scaled: int
    remaining_scaled: Optional[int]
    now: int


def _median(values: list[int]) -> int:
    if not values:
        return 0
    s = sorted(values)
    mid = len(s) // 2
    if len(s) % 2 == 1:
        return s[mid]
    return (s[mid - 1] + s[mid]) // 2


def evaluate_breakers(
    tx: SqliteTx,
    cfg: BreakerConfig,
    inp: BreakerInput,
) -> list[BreakerVerdict]:
    """Evaluate all configured circuit breakers within the active transaction."""
    verdicts: list[BreakerVerdict] = []

    if tx.killed(inp.root):
        verdicts.append(
            BreakerVerdict(
                name="global_kill",
                severity="block",
                detail="principal spending halted",
            )
        )
        return verdicts

    if cfg.task_ceiling_scaled is not None and inp.task_id is not None:
        after = tx.task_total(inp.task_id) + inp.amount_scaled
        if after > cfg.task_ceiling_scaled:
            verdicts.append(
                BreakerVerdict(
                    name="task_ceiling",
                    severity="block",
                    detail=f"task {inp.task_id} would reach {after} against ceiling {cfg.task_ceiling_scaled}",
                )
            )

    w = cfg.velocity_window_seconds
    window_start = inp.now - w
    baseline_start = inp.now - w * (cfg.velocity_baseline_windows + 1)

    events = tx.history_since(inp.root, min(baseline_start, window_start))
    current = (
        sum(e.amount_scaled for e in events if e.ts >= window_start) + inp.amount_scaled
    )
    prior = [e for e in events if baseline_start <= e.ts < window_start]
    if len(prior) >= cfg.velocity_min_samples:
        buckets: dict[int, int] = {}
        for e in prior:
            b = (e.ts - baseline_start) // w
            buckets[b] = buckets.get(b, 0) + e.amount_scaled
        base = _median(list(buckets.values()))
        if base > 0 and current > base * int(round(cfg.velocity_multiple)):
            verdicts.append(
                BreakerVerdict(
                    name="velocity_anomaly",
                    severity="block",
                    detail=f"{current} in the trailing window vs baseline median {base}",
                )
            )

    if inp.remaining_scaled is not None and current > 0:
        # Exact integer cross-multiplication avoids float rounding issues:
        # seconds_left = remaining / (current / w) < burn_rate_warn_seconds
        # iff remaining * w < burn_rate_warn_seconds * current
        if inp.remaining_scaled * w < cfg.burn_rate_warn_seconds * current:
            approx = round((inp.remaining_scaled * w) / current)
            verdicts.append(
                BreakerVerdict(
                    name="burn_rate",
                    severity="alert",
                    detail=f"budget exhausts in ~{approx}s at the current rate",
                )
            )

    if cfg.novel_merchant != "off" and not tx.merchant_seen(inp.root, inp.host):
        verdicts.append(
            BreakerVerdict(
                name="novel_merchant",
                severity=cfg.novel_merchant,
                detail=f"first spend to {inp.host} for this principal",
            )
        )

    return verdicts
