import math
from typing import Iterable

from app.db.models import Alert
from app.schemas.incident import RiskBreakdown

SEVERITY_POINTS = {
    "low": 10,
    "medium": 20,
    "high": 32,
    "critical": 40,
}

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def compute_incident_risk(
    alerts: Iterable[Alert],
    *,
    ti_bonus_points: int = 0,
) -> tuple[int, str, dict]:
    """Compute an explainable 0-100 heuristic triage score (NOT a calibrated probability).

    Factors:
    - severity_points (0-40): max alert severity (unknown/missing defaults to 0)
    - volume_points (0-15): min(15, alert_count * 3)
    - corroboration_points (0 or 10): +10 if both ml_nids and rule_auth alerts co-occur
    - confidence_points (0-15): round(max_valid_confidence * 15), missing/non-finite -> 0
    - ti_bonus_points (0 in Phase A; 0-20 reserved for Phase B)
    """
    alert_list = list(alerts)
    if not alert_list:
        breakdown = RiskBreakdown(
            severity_points=0,
            volume_points=0,
            corroboration_points=0,
            confidence_points=0,
            ti_bonus_points=max(0, ti_bonus_points),
            raw_total=max(0, ti_bonus_points),
            clamped_score=max(0, min(100, ti_bonus_points)),
        )
        return breakdown.clamped_score, "low", breakdown.model_dump()

    max_sev_points = 0
    highest_severity = "low"
    highest_rank = 0
    detector_types: set[str] = set()
    valid_confidences: list[float] = []

    for alert in alert_list:
        sev_key = (alert.severity or "").strip().lower()
        sev_pts = SEVERITY_POINTS.get(sev_key, 0)
        if sev_pts > max_sev_points:
            max_sev_points = sev_pts

        rank = SEVERITY_RANK.get(sev_key, 0)
        if rank > highest_rank:
            highest_rank = rank
            highest_severity = sev_key

        if alert.detector_type:
            detector_types.add(alert.detector_type)

        raw_conf = alert.confidence
        if raw_conf is not None and not isinstance(raw_conf, bool):
            try:
                conf_float = float(raw_conf)
                if math.isfinite(conf_float):
                    valid_confidences.append(max(0.0, min(1.0, conf_float)))
            except (TypeError, ValueError):
                pass

    volume_points = min(15, len(alert_list) * 3)
    corroboration_points = 10 if {"ml_nids", "rule_auth"}.issubset(detector_types) else 0
    confidence_points = round(max(valid_confidences) * 15) if valid_confidences else 0
    safe_ti_bonus = max(0, min(20, int(ti_bonus_points)))

    raw_total = (
        max_sev_points
        + volume_points
        + corroboration_points
        + confidence_points
        + safe_ti_bonus
    )
    clamped_score = max(0, min(100, raw_total))

    breakdown = RiskBreakdown(
        severity_points=max_sev_points,
        volume_points=volume_points,
        corroboration_points=corroboration_points,
        confidence_points=confidence_points,
        ti_bonus_points=safe_ti_bonus,
        raw_total=raw_total,
        clamped_score=clamped_score,
    )
    return clamped_score, highest_severity, breakdown.model_dump()
