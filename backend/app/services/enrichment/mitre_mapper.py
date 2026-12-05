import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.db.models import Alert, Incident, IncidentAlert, NormalizedEvent
from app.schemas.enrichment import (
    IncidentMitreResponse,
    MitreTechniqueMapping,
    UnmappedAlertReason,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _load_mitre_catalog(catalog_path: Path | None = None) -> dict[str, Any]:
    if catalog_path is None:
        repo_root = Path(__file__).resolve().parents[4]
        catalog_path = repo_root / "data" / "threat_intel" / "mitre_techniques.json"
    if not catalog_path.exists():
        return {
            "catalog_version": "unavailable",
            "disclaimer": "MITRE catalog unavailable; no mappings applied.",
            "techniques": {},
        }
    return json.loads(catalog_path.read_text(encoding="utf-8"))


def _collect_event_ids(alerts: list[Alert]) -> list[UUID]:
    ids: set[UUID] = set()
    for alert in alerts:
        if alert.event_id is not None:
            ids.add(alert.event_id)
        if isinstance(alert.evidence, dict):
            raw_ids = alert.evidence.get("event_ids")
            if isinstance(raw_ids, list):
                for raw_id in raw_ids:
                    try:
                        ids.add(UUID(str(raw_id)))
                    except (TypeError, ValueError):
                        continue
    return list(ids)


def map_incident_mitre(
    db: Session,
    *,
    incident_id: UUID,
    catalog_path: Path | None = None,
) -> IncidentMitreResponse:
    """Deterministically map an incident to MITRE ATT&CK techniques based on verified evidence."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    alerts = list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
            .order_by(Alert.created_at.asc(), Alert.id.asc())
        ).all()
    )

    event_ids = _collect_event_ids(alerts)
    events_by_id: dict[UUID, NormalizedEvent] = {}
    if event_ids:
        events = list(
            db.scalars(select(NormalizedEvent).where(NormalizedEvent.id.in_(event_ids))).all()
        )
        events_by_id = {ev.id: ev for ev in events}

    catalog = _load_mitre_catalog(catalog_path)
    catalog_version = str(catalog.get("catalog_version", "1.0"))
    disclaimer = str(
        catalog.get(
            "disclaimer",
            "Mappings provide explainable analyst context only and do not constitute proof that an attack occurred.",
        )
    )
    techniques_meta: dict[str, dict[str, Any]] = catalog.get("techniques", {})

    mapped_by_id: dict[str, MitreTechniqueMapping] = {}
    unmapped_reasons: list[UnmappedAlertReason] = []
    nids_alerts_by_ip: dict[str, list[tuple[Alert, NormalizedEvent]]] = defaultdict(list)

    for alert in alerts:
        ev_dict = alert.evidence if isinstance(alert.evidence, dict) else None
        if ev_dict is None:
            unmapped_reasons.append(
                UnmappedAlertReason(
                    alert_id=alert.id,
                    detector_name=alert.detector_name,
                    reason="Missing or malformed alert evidence.",
                )
            )
            continue

        if alert.detector_type == "rule_auth":
            if alert.detector_name == "RULE_AUTH_PRIVILEGED_FAILURE":
                unmapped_reasons.append(
                    UnmappedAlertReason(
                        alert_id=alert.id,
                        detector_name=alert.detector_name,
                        reason="Failed privileged login alone does not establish valid-account use (T1078).",
                    )
                )
                continue

            if alert.detector_name == "RULE_AUTH_BRUTE_FORCE":
                failure_count = ev_dict.get("failure_count")
                raw_ev_ids = ev_dict.get("event_ids")
                if (
                    isinstance(failure_count, int)
                    and not isinstance(failure_count, bool)
                    and failure_count >= 5
                    and isinstance(raw_ev_ids, list)
                    and len(raw_ev_ids) >= 5
                ):
                    # Verify linked failure events when present in DB
                    conflict = False
                    for raw_id in raw_ev_ids:
                        try:
                            uid = UUID(str(raw_id))
                        except ValueError:
                            conflict = True
                            break
                        linked_ev = events_by_id.get(uid)
                        if linked_ev is not None and (
                            linked_ev.event_action != "login_failed"
                            or linked_ev.outcome != "failure"
                        ):
                            conflict = True
                            break

                    if conflict:
                        unmapped_reasons.append(
                            UnmappedAlertReason(
                                alert_id=alert.id,
                                detector_name=alert.detector_name,
                                reason="Conflicting or invalid failure event records for T1110.",
                            )
                        )
                    else:
                        meta = techniques_meta.get("T1110", {})
                        mapped_by_id["T1110"] = MitreTechniqueMapping(
                            technique_id="T1110",
                            name=meta.get("name", "Brute Force"),
                            tactic=meta.get("tactic", "Credential Access"),
                            observed_evidence={
                                "detector_name": alert.detector_name,
                                "src_ip": ev_dict.get("src_ip"),
                                "failure_count": failure_count,
                                "event_ids": [str(x) for x in raw_ev_ids],
                            },
                            rationale=(
                                f"Observed {failure_count} repeated authentication failures "
                                f"from {ev_dict.get('src_ip') or 'unknown'} within the detection window."
                            ),
                            limitations=meta.get(
                                "limitations",
                                "Repeated failures are consistent with brute-force attempts, not definitive proof.",
                            ),
                        )
                else:
                    unmapped_reasons.append(
                        UnmappedAlertReason(
                            alert_id=alert.id,
                            detector_name=alert.detector_name,
                            reason="Insufficient failure_count or event_ids for T1110.",
                        )
                    )
                continue

            if alert.detector_name == "RULE_AUTH_COMPROMISE_SUSPECTED":
                prior_failures = ev_dict.get("prior_failure_count")
                raw_ev_ids = ev_dict.get("event_ids")
                linked_success = events_by_id.get(alert.event_id) if alert.event_id else None

                # T1078 requires verified linked NormalizedEvent with login_success + success
                if (
                    linked_success is not None
                    and linked_success.event_action == "login_success"
                    and linked_success.outcome == "success"
                ):
                    meta_1078 = techniques_meta.get("T1078", {})
                    mapped_by_id["T1078"] = MitreTechniqueMapping(
                        technique_id="T1078",
                        name=meta_1078.get("name", "Valid Accounts"),
                        tactic=meta_1078.get("tactic", "Initial Access"),
                        observed_evidence={
                            "detector_name": alert.detector_name,
                            "src_ip": linked_success.src_ip,
                            "username": linked_success.username,
                            "success_event_id": str(linked_success.id),
                            "event_action": linked_success.event_action,
                            "outcome": linked_success.outcome,
                        },
                        rationale=(
                            f"Verified successful login event ({linked_success.id}) for account "
                            f"'{linked_success.username or 'unknown'}' following repeated failures."
                        ),
                        limitations=meta_1078.get(
                            "limitations",
                            "Indicates potential valid-account use; analyst must confirm legitimacy.",
                        ),
                    )
                else:
                    unmapped_reasons.append(
                        UnmappedAlertReason(
                            alert_id=alert.id,
                            detector_name=alert.detector_name,
                            reason="T1078 not mapped: linked NormalizedEvent does not confirm login_success with outcome='success'.",
                        )
                    )

                # T1110 candidate if prior_failure_count >= 3 and supporting failure event_ids exist
                if (
                    isinstance(prior_failures, int)
                    and not isinstance(prior_failures, bool)
                    and prior_failures >= 3
                    and isinstance(raw_ev_ids, list)
                    and len(raw_ev_ids) >= 4
                    and "T1110" not in mapped_by_id
                ):
                    meta_1110 = techniques_meta.get("T1110", {})
                    mapped_by_id["T1110"] = MitreTechniqueMapping(
                        technique_id="T1110",
                        name=meta_1110.get("name", "Brute Force"),
                        tactic=meta_1110.get("tactic", "Credential Access"),
                        observed_evidence={
                            "detector_name": alert.detector_name,
                            "src_ip": ev_dict.get("src_ip"),
                            "prior_failure_count": prior_failures,
                            "event_ids": [str(x) for x in raw_ev_ids],
                        },
                        rationale=(
                            f"Observed {prior_failures} prior failed logins preceding a login attempt."
                        ),
                        limitations=meta_1110.get(
                            "limitations",
                            "Consistent with brute-force attempts, not definitive proof.",
                        ),
                    )
                continue

        elif alert.detector_type == "ml_nids":
            linked_flow = events_by_id.get(alert.event_id) if alert.event_id else None
            if (
                linked_flow is not None
                and linked_flow.source_type == "nids_flow"
                and linked_flow.src_ip
                and linked_flow.dst_port is not None
            ):
                nids_alerts_by_ip[linked_flow.src_ip].append((alert, linked_flow))
            else:
                unmapped_reasons.append(
                    UnmappedAlertReason(
                        alert_id=alert.id,
                        detector_name=alert.detector_name,
                        reason="Insufficient linked nids_flow event evidence for T1046.",
                    )
                )

    # Evaluate T1046 across linked nids_flow events per source IP (>= 3 distinct dst_port values)
    for src_ip, pairs in sorted(nids_alerts_by_ip.items()):
        distinct_ports = sorted({ev.dst_port for _, ev in pairs if ev.dst_port is not None})
        if len(distinct_ports) >= 3:
            meta_1046 = techniques_meta.get("T1046", {})
            mapped_by_id["T1046"] = MitreTechniqueMapping(
                technique_id="T1046",
                name=meta_1046.get("name", "Network Service Discovery"),
                tactic=meta_1046.get("tactic", "Discovery"),
                observed_evidence={
                    "detector_name": "ml_nids",
                    "src_ip": src_ip,
                    "distinct_dst_ports": distinct_ports,
                    "distinct_port_count": len(distinct_ports),
                    "event_ids": [str(ev.id) for _, ev in pairs],
                },
                rationale=(
                    f"Observed {len(distinct_ports)} distinct destination ports ({distinct_ports}) "
                    f"targeted from {src_ip} across linked nids_flow events."
                ),
                limitations=meta_1046.get(
                    "limitations",
                    "Multiple destination ports are consistent with service discovery, not proof of an attack.",
                ),
            )
        else:
            for alert, _ in pairs:
                unmapped_reasons.append(
                    UnmappedAlertReason(
                        alert_id=alert.id,
                        detector_name=alert.detector_name,
                        reason=(
                            f"Insufficient evidence for T1046: only {len(distinct_ports)} distinct "
                            "destination port(s) observed from this source IP (requires >= 3)."
                        ),
                    )
                )

    ordered_techniques = [mapped_by_id[k] for k in sorted(mapped_by_id.keys())]
    ordered_tactics = sorted({t.tactic for t in ordered_techniques})

    incident.mitre_tactics = ordered_tactics
    incident.mitre_techniques = [t.model_dump() for t in ordered_techniques]
    incident.updated_at = _utc_now()

    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error while persisting MITRE ATT&CK mappings.",
        ) from exc

    return IncidentMitreResponse(
        incident_id=incident.id,
        catalog_version=catalog_version,
        disclaimer=disclaimer,
        mitre_tactics=ordered_tactics,
        mitre_techniques=ordered_techniques,
        unmapped_alerts=unmapped_reasons,
    )
