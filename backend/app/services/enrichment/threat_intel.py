import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db.models import Alert, Incident, IncidentAlert, ThreatIntelCache
from app.schemas.enrichment import IncidentEnrichResponse
from app.services.correlation.risk_scorer import compute_incident_risk

TI_BONUS_BY_REPUTATION = {
    "malicious": 20,
    "suspicious": 10,
    "benign": 0,
    "unknown": 0,
}

# Explicit non-global / documentation / CGNAT / benchmarking ranges to block from external queries
_BLOCKED_V4_NETWORKS = (
    ipaddress.IPv4Network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.IPv4Network("192.0.2.0/24"),    # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("198.18.0.0/15"),   # RFC 2544 Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"), # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
)

_BLOCKED_V6_NETWORKS = (
    ipaddress.IPv6Network("2001:db8::/32"),   # RFC 3849 Documentation
    ipaddress.IPv6Network("fc00::/7"),        # RFC 4193 Unique Local
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def is_globally_routable_public_ip(ip_str: str) -> bool:
    """Return True ONLY if ip_str is a valid, globally routable public IPv4 or IPv6 address."""
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_globally_routable_public_ip(str(ip.ipv4_mapped))

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    if isinstance(ip, ipaddress.IPv4Address):
        return not any(ip in net for net in _BLOCKED_V4_NETWORKS)

    return not any(ip in net for net in _BLOCKED_V6_NETWORKS)


def _load_local_iocs(feed_path: Path | None = None) -> dict[str, dict[str, Any]]:
    if feed_path is None:
        repo_root = Path(__file__).resolve().parents[4]
        feed_path = repo_root / "data" / "threat_intel" / "local_iocs.json"
    if not feed_path.exists():
        return {}
    try:
        data = json.loads(feed_path.read_text(encoding="utf-8"))
        indicators = data.get("indicators", {})
        return indicators if isinstance(indicators, dict) else {}
    except Exception:
        return {}


def _query_abuseipdb(ip_str: str, api_key: str, timeout_seconds: float) -> tuple[dict[str, Any] | None, str | None]:
    """Query AbuseIPDB v2 check endpoint. Never returns or logs the API key."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ip_str, "maxAgeInDays": "90"}

    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            resp = client.get(url, headers=headers, params=params)
        if resp.status_code == 429:
            return None, "External Threat Intel rate limit exceeded (HTTP 429); using fallback."
        if resp.status_code in (401, 403):
            return None, "External Threat Intel authentication failed; using fallback."
        if resp.status_code >= 400:
            return None, f"External Threat Intel returned HTTP {resp.status_code}; using fallback."

        payload = resp.json().get("data", {})
        abuse_score = int(payload.get("abuseConfidenceScore", 0))
        if abuse_score >= 75:
            rep = "malicious"
        elif abuse_score >= 25:
            rep = "suspicious"
        else:
            rep = "benign"

        return {
            "reputation": rep,
            "confidence_score": round(min(1.0, max(0.0, abuse_score / 100.0)), 4),
            "source": "abuseipdb",
            "is_synthetic_test": False,
            "raw_response": {
                "abuseConfidenceScore": abuse_score,
                "totalReports": payload.get("totalReports", 0),
                "countryCode": payload.get("countryCode"),
            },
        }, None
    except (httpx.HTTPError, ValueError):
        return None, "External Threat Intel request failed or timed out; using fallback."


def enrich_incident(
    db: Session,
    *,
    incident_id: UUID,
    local_feed_path: Path | None = None,
) -> IncidentEnrichResponse:
    """Enrich an incident's primary_src_ip using cache, local IOCs, or opt-in external provider."""
    incident = db.scalar(select(Incident).where(Incident.id == incident_id))
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Incident not found.",
        )

    linked_alerts = list(
        db.scalars(
            select(Alert)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
        ).all()
    )

    indicator = (incident.primary_src_ip or "").strip() or None
    warnings: list[str] = []

    if indicator is None:
        score, highest_sev, breakdown = compute_incident_risk(linked_alerts, ti_bonus_points=0)
        summary = {
            "indicator": None,
            "reputation": "unknown",
            "confidence_score": 0.0,
            "source": "none",
            "is_synthetic_test": False,
            "ti_bonus_points": 0,
            "note": "Incident has no primary_src_ip indicator to enrich.",
        }
        incident.threat_intel_summary = summary
        incident.risk_score = score
        incident.severity = highest_sev
        incident.risk_breakdown = breakdown
        incident.updated_at = _utc_now()
        try:
            db.commit()
        except SQLAlchemyError as exc:
            db.rollback()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Database error while persisting threat intelligence enrichment.",
            ) from exc
        return IncidentEnrichResponse(
            incident_id=incident.id,
            indicator=None,
            reputation="unknown",
            confidence_score=0.0,
            source="none",
            is_synthetic_test=False,
            cache_hit=False,
            ti_bonus_points=0,
            risk_score=score,
            risk_breakdown=breakdown,
            warnings=["Incident has no primary_src_ip indicator."],
        )

    now = _utc_now()
    cached = db.scalar(select(ThreatIntelCache).where(ThreatIntelCache.indicator == indicator))
    cache_hit = False
    should_cache = True

    if cached is not None and _ensure_utc(cached.expires_at) > now:
        cache_hit = True
        reputation = cached.reputation
        confidence_score = cached.confidence_score
        source = cached.source
        is_synthetic_test = cached.is_synthetic_test
        raw_response = cached.raw_response
    else:
        local_iocs = _load_local_iocs(local_feed_path)
        local_match = local_iocs.get(indicator)

        if local_match is not None:
            reputation = local_match.get("reputation", "unknown")
            confidence_score = float(local_match.get("confidence_score", 0.0))
            source = "local_synthetic_feed"
            is_synthetic_test = bool(local_match.get("is_synthetic_test", True))
            raw_response = local_match
        elif settings.ti_provider == "abuseipdb":
            if not is_globally_routable_public_ip(indicator):
                reputation = "unknown"
                confidence_score = 0.0
                source = "blocked_non_global"
                is_synthetic_test = False
                raw_response = {"reason": "non_global_ip_blocked_from_external_lookup"}
                warnings.append(
                    "Indicator is not a globally routable public IP; external lookup blocked."
                )
            elif not settings.abuseipdb_api_key:
                reputation = "unknown"
                confidence_score = 0.0
                source = "fallback"
                is_synthetic_test = False
                raw_response = None
                should_cache = False
                warnings.append("ABUSEIPDB_API_KEY is not configured; using fallback.")
            else:
                ext_res, ext_warn = _query_abuseipdb(
                    indicator,
                    settings.abuseipdb_api_key,
                    settings.ti_request_timeout_seconds,
                )
                if ext_warn:
                    warnings.append(ext_warn)
                if ext_res is not None:
                    reputation = ext_res["reputation"]
                    confidence_score = ext_res["confidence_score"]
                    source = ext_res["source"]
                    is_synthetic_test = False
                    raw_response = ext_res["raw_response"]
                else:
                    reputation = "unknown"
                    confidence_score = 0.0
                    source = "fallback"
                    is_synthetic_test = False
                    raw_response = None
                    should_cache = False
        else:
            reputation = "unknown"
            confidence_score = 0.0
            source = "local_synthetic_feed"
            is_synthetic_test = False
            raw_response = None

        if should_cache:
            expires_at = now + timedelta(hours=settings.ti_cache_ttl_hours)
            if cached is None:
                cached = ThreatIntelCache(
                    indicator=indicator,
                    indicator_type="ip",
                    reputation=reputation,
                    confidence_score=confidence_score,
                    source=source,
                    is_synthetic_test=is_synthetic_test,
                    raw_response=raw_response,
                    fetched_at=now,
                    expires_at=expires_at,
                )
                db.add(cached)
            else:
                cached.reputation = reputation
                cached.confidence_score = confidence_score
                cached.source = source
                cached.is_synthetic_test = is_synthetic_test
                cached.raw_response = raw_response
                cached.fetched_at = now
                cached.expires_at = expires_at

    ti_bonus = TI_BONUS_BY_REPUTATION.get(reputation, 0)
    score, highest_sev, breakdown = compute_incident_risk(linked_alerts, ti_bonus_points=ti_bonus)

    summary = {
        "indicator": indicator,
        "reputation": reputation,
        "confidence_score": confidence_score,
        "source": source,
        "is_synthetic_test": is_synthetic_test,
        "cache_hit": cache_hit,
        "ti_bonus_points": ti_bonus,
        "enriched_at": now.isoformat(),
    }
    if is_synthetic_test:
        summary["note"] = "RFC 5737 synthetic test indicator — not real reputation intelligence."

    incident.threat_intel_summary = summary
    incident.risk_score = score
    incident.severity = highest_sev
    incident.risk_breakdown = breakdown
    incident.updated_at = now

    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error while persisting threat intelligence enrichment.",
        ) from exc

    return IncidentEnrichResponse(
        incident_id=incident.id,
        indicator=indicator,
        reputation=reputation,  # type: ignore[arg-type]
        confidence_score=confidence_score,
        source=source,
        is_synthetic_test=is_synthetic_test,
        cache_hit=cache_hit,
        ti_bonus_points=ti_bonus,
        risk_score=score,
        risk_breakdown=breakdown,
        warnings=warnings,
    )
