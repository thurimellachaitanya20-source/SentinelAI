from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.db.models import NormalizedEvent
from app.schemas.detection import AlertSeverity, DetectorType

BRUTE_FORCE_MIN_FAILURES = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)  # 300s inclusive

COMPROMISE_MIN_FAILURES = 3
COMPROMISE_WINDOW = timedelta(minutes=10)  # 600s inclusive

PRIVILEGED_USERNAMES = {"root", "admin", "administrator"}


@dataclass
class AlertCandidate:
    """Intermediate alert candidate produced by a detector before DB deduplication."""

    dedup_key: str
    batch_id: Any
    event_id: Any
    detector_type: DetectorType
    detector_name: str
    title: str
    description: str
    severity: AlertSeverity
    confidence: float
    evidence: dict[str, Any]


@dataclass
class AuthRuleResult:
    """Output of evaluating authentication rules."""

    alerts: list[AlertCandidate] = field(default_factory=list)
    skipped_events: int = 0


def _ensure_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _is_login_failure(ev: NormalizedEvent) -> bool:
    return ev.event_action == "login_failed" and ev.outcome == "failure"


def _is_login_success(ev: NormalizedEvent) -> bool:
    return ev.event_action == "login_success" and ev.outcome == "success"


def evaluate_auth_rules(events: list[NormalizedEvent]) -> AuthRuleResult:
    """Evaluate deterministic authentication-log rules on source_type='auth' events."""
    result = AuthRuleResult()
    valid_events: list[NormalizedEvent] = []

    for ev in events:
        if ev.timestamp is None:
            result.skipped_events += 1
            continue
        valid_events.append(ev)

    # Sort deterministically by (timestamp, id) to handle out-of-order and equal timestamps
    valid_events.sort(key=lambda e: (_ensure_utc(e.timestamp), str(e.id)))

    # 1. Independent rule: RULE_AUTH_PRIVILEGED_FAILURE
    for ev in valid_events:
        if _is_login_failure(ev) and ev.username and ev.username.strip().lower() in PRIVILEGED_USERNAMES:
            result.alerts.append(
                AlertCandidate(
                    dedup_key=f"rule_auth:RULE_AUTH_PRIVILEGED_FAILURE:{ev.id}",
                    batch_id=ev.batch_id,
                    event_id=ev.id,
                    detector_type=DetectorType.RULE_AUTH,
                    detector_name="RULE_AUTH_PRIVILEGED_FAILURE",
                    title=f"Privileged account login failure ({ev.username})",
                    description=(
                        f"Failed login attempt for privileged account '{ev.username}' "
                        f"from source IP {ev.src_ip or 'unknown'}."
                    ),
                    severity=AlertSeverity.MEDIUM,
                    confidence=1.0,
                    evidence={
                        "rule_id": "RULE_AUTH_PRIVILEGED_FAILURE",
                        "username": ev.username,
                        "src_ip": ev.src_ip,
                        "event_ids": [str(ev.id)],
                    },
                )
            )

    # 2. Sliding-window rule: RULE_AUTH_BRUTE_FORCE (>= 5 failures from one src_ip in <= 5 min)
    failures_by_ip: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for ev in valid_events:
        if _is_login_failure(ev) and ev.src_ip:
            failures_by_ip[ev.src_ip].append(ev)

    for src_ip, ip_failures in failures_by_ip.items():
        i = 0
        n = len(ip_failures)
        while i < n:
            t_start = _ensure_utc(ip_failures[i].timestamp)
            j = i
            while j < n and (_ensure_utc(ip_failures[j].timestamp) - t_start) <= BRUTE_FORCE_WINDOW:
                j += 1
            window_events = ip_failures[i:j]
            if len(window_events) >= BRUTE_FORCE_MIN_FAILURES:
                anchor = window_events[0]
                result.alerts.append(
                    AlertCandidate(
                        dedup_key=f"rule_auth:RULE_AUTH_BRUTE_FORCE:{src_ip}:{anchor.id}",
                        batch_id=anchor.batch_id,
                        event_id=anchor.id,
                        detector_type=DetectorType.RULE_AUTH,
                        detector_name="RULE_AUTH_BRUTE_FORCE",
                        title=f"Brute-force login failures from {src_ip}",
                        description=(
                            f"Detected {len(window_events)} failed logins from {src_ip} "
                            "within 5 minutes."
                        ),
                        severity=AlertSeverity.HIGH,
                        confidence=1.0,
                        evidence={
                            "rule_id": "RULE_AUTH_BRUTE_FORCE",
                            "src_ip": src_ip,
                            "failure_count": len(window_events),
                            "window_seconds": int(BRUTE_FORCE_WINDOW.total_seconds()),
                            "event_ids": [str(e.id) for e in window_events],
                        },
                    )
                )
                # Advance past this burst so one burst yields one deterministic alert
                i = j
            else:
                i += 1

    # 3. Sequence rule: RULE_AUTH_COMPROMISE_SUSPECTED (>= 3 failures then success within <= 10 min)
    events_by_pair: dict[tuple[str, str], list[NormalizedEvent]] = defaultdict(list)
    for ev in valid_events:
        if ev.src_ip and ev.username:
            events_by_pair[(ev.src_ip, ev.username.strip().lower())].append(ev)

    for (src_ip, username_lower), pair_events in events_by_pair.items():
        recent_failures: list[NormalizedEvent] = []
        for ev in pair_events:
            ev_ts = _ensure_utc(ev.timestamp)
            if _is_login_failure(ev):
                recent_failures.append(ev)
            elif _is_login_success(ev):
                matching_failures = [
                    f
                    for f in recent_failures
                    if timedelta(0) <= (ev_ts - _ensure_utc(f.timestamp)) <= COMPROMISE_WINDOW
                ]
                if len(matching_failures) >= COMPROMISE_MIN_FAILURES:
                    matched_ids = [str(f.id) for f in matching_failures] + [str(ev.id)]
                    result.alerts.append(
                        AlertCandidate(
                            dedup_key=(
                                f"rule_auth:RULE_AUTH_COMPROMISE_SUSPECTED:"
                                f"{src_ip}:{username_lower}:{ev.id}"
                            ),
                            batch_id=ev.batch_id,
                            event_id=ev.id,
                            detector_type=DetectorType.RULE_AUTH,
                            detector_name="RULE_AUTH_COMPROMISE_SUSPECTED",
                            title=f"Successful login after repeated failures ({ev.username}@{src_ip})",
                            description=(
                                f"User '{ev.username}' succeeded logging in from {src_ip} "
                                f"after {len(matching_failures)} failed attempts within 10 minutes."
                            ),
                            severity=AlertSeverity.CRITICAL,
                            confidence=1.0,
                            evidence={
                                "rule_id": "RULE_AUTH_COMPROMISE_SUSPECTED",
                                "src_ip": src_ip,
                                "username": ev.username,
                                "prior_failure_count": len(matching_failures),
                                "window_seconds": int(COMPROMISE_WINDOW.total_seconds()),
                                "event_ids": matched_ids,
                            },
                        )
                    )
                    # Reset failure history after compromise alert
                    recent_failures.clear()

    return result
