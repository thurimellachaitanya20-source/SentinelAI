from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from app.schemas.event import EventOutcome, NormalizedEventCreate, SourceType


def test_valid_synthetic_auth_event():
    event = NormalizedEventCreate(
        timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
        source_type=SourceType.AUTH,
        source_name="synthetic-ssh-auth",
        src_ip="192.168.1.50",
        dst_ip="10.0.0.10",
        dst_port=22,
        protocol="SSH",
        username="admin",
        hostname="web-srv-01",
        event_action="login_failed",
        outcome=EventOutcome.FAILURE,
        raw_log="Failed password for admin from 192.168.1.50 port 51234 ssh2",
    )
    assert event.source_type == SourceType.AUTH
    assert str(event.src_ip) == "192.168.1.50"
    assert event.outcome == EventOutcome.FAILURE


def test_valid_synthetic_nids_flow_event():
    event = NormalizedEventCreate(
        timestamp=datetime(2026, 12, 4, 10, 5, 0, tzinfo=timezone.utc),
        source_type=SourceType.NIDS_FLOW,
        source_name="synthetic-nids",
        src_ip="203.0.113.10",
        dst_ip="10.0.0.25",
        dst_port=443,
        protocol="TCP",
        event_action="flow_observed",
        ml_features={"flow_duration": 1200.5, "total_fwd_packets": 18},
        raw_log={"flow_id": "synthetic-001"},
    )
    assert event.ml_features == {"flow_duration": 1200.5, "total_fwd_packets": 18}


def test_invalid_ip_or_port_rejected():
    with pytest.raises(ValidationError):
        NormalizedEventCreate(
            timestamp=datetime.now(timezone.utc),
            source_type=SourceType.FIREWALL,
            source_name="synthetic-fw",
            src_ip="not-an-ip",
            dst_port=70000,
            event_action="connection_blocked",
            raw_log="invalid",
        )
