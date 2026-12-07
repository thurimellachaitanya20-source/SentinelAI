from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.exc import OperationalError

from app.db.models import Alert, AlertReviewHistory, NormalizedEvent
from app.db.session import get_db
from app.main import app
from app.services.detection.auth_rules import evaluate_auth_rules
from app.services.detection.ml_detector import NidsMLDetector


class InMemoryDetectionDB:
    """Isolated in-memory session stub for M3 detection, alert review, and alert API tests."""

    def __init__(self, events: list[NormalizedEvent] | None = None) -> None:
        self.events: list[NormalizedEvent] = events or []
        self.alerts: list[Alert] = []
        self.review_history: list[AlertReviewHistory] = []
        self.committed = False
        self.rolled_back = False

    def add(self, obj) -> None:
        if isinstance(obj, AlertReviewHistory):
            if obj.id is None:
                obj.id = uuid4()
            if obj.changed_at is None:
                obj.changed_at = datetime.now(timezone.utc)
            self.review_history.append(obj)

    def add_all(self, objs) -> None:
        for obj in objs:
            if isinstance(obj, Alert):
                if obj.id is None:
                    obj.id = uuid4()
                if obj.created_at is None:
                    obj.created_at = datetime.now(timezone.utc)
                if obj.disposition is None:
                    obj.disposition = "needs_review"
                self.alerts.append(obj)

    def commit(self) -> None:
        self.committed = True

    def refresh(self, obj) -> None:
        return None

    def rollback(self) -> None:
        self.rolled_back = True

    @staticmethod
    def _compile_params(stmt) -> dict:
        compiled = stmt.compile()
        return dict(compiled.params)

    def _filter_alerts(self, stmt, *, include_disposition: bool = True) -> list[Alert]:
        params = self._compile_params(stmt)
        text_sql = str(stmt)
        rows = list(self.alerts)
        if "alerts.detector_type =" in text_sql:
            det_val = params.get("detector_type_1")
            if det_val is not None:
                rows = [a for a in rows if a.detector_type == det_val]
        if "alerts.severity =" in text_sql:
            sev_val = params.get("severity_1")
            if sev_val is not None:
                rows = [a for a in rows if a.severity == sev_val]
        if "alerts.batch_id =" in text_sql:
            batch_val = params.get("batch_id_1")
            if batch_val is not None:
                rows = [a for a in rows if a.batch_id == batch_val]
        if include_disposition and "alerts.disposition =" in text_sql:
            disp_val = params.get("disposition_1")
            if disp_val is not None:
                rows = [a for a in rows if a.disposition == disp_val]
        return rows

    def execute(self, stmt):
        text_sql = str(stmt)
        if "alerts.disposition" in text_sql:
            filtered = self._filter_alerts(stmt, include_disposition=False)
            counts: dict[str, int] = {}
            for a in filtered:
                counts[a.disposition] = counts.get(a.disposition, 0) + 1
            rows = list(counts.items())
        else:
            rows = []

        class _ExecResult:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _ExecResult(rows)

    def scalar(self, stmt):
        text_sql = str(stmt)
        params = self._compile_params(stmt)
        if "count(*)" in text_sql.lower() and "alerts" in text_sql:
            return len(self._filter_alerts(stmt))
        if "FROM alerts" in text_sql and "alerts.id =" in text_sql:
            target_id = params.get("id_1")
            for a in self.alerts:
                if a.id == target_id:
                    return a
            return None
        if "alerts" in text_sql:
            return len(self.alerts)
        return 0

    def scalars(self, stmt):
        text_sql = str(stmt)
        params = self._compile_params(stmt)
        if "SELECT alerts.dedup_key" in text_sql:
            rows = [a.dedup_key for a in self.alerts]
        elif "FROM alert_review_history" in text_sql:
            target_alert = params.get("alert_id_1")
            rows = sorted(
                [h for h in self.review_history if h.alert_id == target_alert],
                key=lambda h: (h.changed_at, str(h.id)),
            )
        elif "FROM alerts" in text_sql:
            filtered = sorted(self._filter_alerts(stmt), key=lambda a: a.created_at, reverse=True)
            start = int(getattr(stmt, "_offset", 0) or 0)
            limit_val = getattr(stmt, "_limit", None)
            if isinstance(limit_val, int):
                rows = filtered[start : start + limit_val]
            else:
                rows = filtered[start:]
        else:
            rows = list(self.events)

        class _Result:
            def __init__(self, data):
                self._data = data

            def all(self):
                return self._data

        return _Result(rows)


def _make_auth_event(
    *,
    ts: datetime | None,
    src_ip: str | None = "192.168.1.50",
    username: str | None = "jdoe",
    action: str = "login_failed",
    outcome: str = "failure",
    batch_id=None,
) -> NormalizedEvent:
    return NormalizedEvent(
        id=uuid4(),
        batch_id=batch_id or uuid4(),
        timestamp=ts,  # type: ignore[arg-type]
        source_type="auth",
        source_name="synthetic-auth",
        src_ip=src_ip,
        dst_ip="10.0.0.10",
        dst_port=22,
        protocol="SSH",
        username=username,
        hostname="web-srv-01",
        event_action=action,
        outcome=outcome,
        ml_features=None,
        raw_log="{}",
        created_at=datetime.now(timezone.utc),
    )


def _make_nids_event(
    *,
    ml_features: dict | None,
    src_port: int | None = 54321,
    dst_port: int | None = 443,
    batch_id=None,
) -> NormalizedEvent:
    return NormalizedEvent(
        id=uuid4(),
        batch_id=batch_id or uuid4(),
        timestamp=datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc),
        source_type="nids_flow",
        source_name="synthetic-nids",
        src_ip="203.0.113.10",
        src_port=src_port,
        dst_ip="10.0.0.25",
        dst_port=dst_port,
        protocol="TCP",
        username=None,
        hostname=None,
        event_action="flow_observed",
        outcome="unknown",
        ml_features=ml_features,
        raw_log="{}",
        created_at=datetime.now(timezone.utc),
    )


def test_auth_benign_events_produce_zero_alerts():
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_auth_event(ts=t0, username="alice", action="login_success", outcome="success"),
        _make_auth_event(ts=t0 + timedelta(seconds=10), username="bob", action="login_failed", outcome="failure"),
    ]
    res = evaluate_auth_rules(events)
    assert res.alerts == []
    assert res.skipped_events == 0


def test_auth_privileged_failure_fires_independently():
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    ev = _make_auth_event(ts=t0, username="Admin", action="login_failed", outcome="failure")
    res = evaluate_auth_rules([ev])
    assert len(res.alerts) == 1
    assert res.alerts[0].detector_name == "RULE_AUTH_PRIVILEGED_FAILURE"
    assert res.alerts[0].evidence["event_ids"] == [str(ev.id)]


def test_auth_brute_force_inclusive_window_and_out_of_order():
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    # 5 failures at exact 300s boundary, inserted out of chronological order
    e1 = _make_auth_event(ts=t0, username="u1")
    e2 = _make_auth_event(ts=t0, username="u1")  # equal timestamp
    e3 = _make_auth_event(ts=t0 + timedelta(seconds=120), username="u1")
    e4 = _make_auth_event(ts=t0 + timedelta(seconds=240), username="u1")
    e5 = _make_auth_event(ts=t0 + timedelta(seconds=300), username="u1")

    res = evaluate_auth_rules([e5, e3, e1, e4, e2])
    bf_alerts = [a for a in res.alerts if a.detector_name == "RULE_AUTH_BRUTE_FORCE"]
    assert len(bf_alerts) == 1
    assert set(bf_alerts[0].evidence["event_ids"]) == {
        str(e1.id),
        str(e2.id),
        str(e3.id),
        str(e4.id),
        str(e5.id),
    }

    # 301s span for 5th event must NOT trigger brute force
    e5_late = _make_auth_event(ts=t0 + timedelta(seconds=301), username="u1")
    res_late = evaluate_auth_rules([e1, e2, e3, e4, e5_late])
    assert [a for a in res_late.alerts if a.detector_name == "RULE_AUTH_BRUTE_FORCE"] == []


def test_auth_compromise_suspected_exact_boundary():
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    f1 = _make_auth_event(ts=t0, username="deploy")
    f2 = _make_auth_event(ts=t0 + timedelta(seconds=60), username="deploy")
    f3 = _make_auth_event(ts=t0 + timedelta(seconds=120), username="deploy")
    s_ok = _make_auth_event(
        ts=t0 + timedelta(seconds=600),
        username="deploy",
        action="login_success",
        outcome="success",
    )

    res = evaluate_auth_rules([f1, f2, f3, s_ok])
    comp = [a for a in res.alerts if a.detector_name == "RULE_AUTH_COMPROMISE_SUSPECTED"]
    assert len(comp) == 1
    assert comp[0].evidence["event_ids"] == [str(f1.id), str(f2.id), str(f3.id), str(s_ok.id)]

    # 601s after f1 leaves only 2 failures within 600s -> must NOT trigger
    s_late = _make_auth_event(
        ts=t0 + timedelta(seconds=601),
        username="deploy",
        action="login_success",
        outcome="success",
    )
    res_late = evaluate_auth_rules([f1, f2, f3, s_late])
    assert [a for a in res_late.alerts if a.detector_name == "RULE_AUTH_COMPROMISE_SUSPECTED"] == []


def test_auth_missing_timestamp_skipped_safely():
    ev = _make_auth_event(ts=None, username="admin")
    res = evaluate_auth_rules([ev])
    assert res.alerts == []
    assert res.skipped_events == 1


def test_ml_detector_scores_synthetic_flows_and_skips_invalid_features():
    benign = _make_nids_event(
        ml_features={"flow_duration": 1200.5, "total_fwd_packets": 12, "total_bwd_packets": 10},
        dst_port=443,
        src_port=54321,
    )
    suspicious = _make_nids_event(
        ml_features={"flow_duration": 15.0, "total_fwd_packets": 950, "total_bwd_packets": 1},
        dst_port=4444,
        src_port=55555,
    )
    missing_feat = _make_nids_event(ml_features={"flow_duration": 10.0}, dst_port=80)
    nan_feat = _make_nids_event(
        ml_features={"flow_duration": float("nan"), "total_fwd_packets": 1, "total_bwd_packets": 1},
        dst_port=80,
    )

    detector = NidsMLDetector()
    res = detector.evaluate([benign, suspicious, missing_feat, nan_feat])

    assert res.ml_status == "loaded"
    assert res.skipped_events == 2
    assert len(res.alerts) == 1
    assert res.alerts[0].event_id == suspicious.id
    assert res.alerts[0].detector_type.value == "ml_nids"


def test_detect_run_fallback_when_ml_model_missing_and_idempotency(client):
    batch_id = uuid4()
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    auth_ev = _make_auth_event(ts=t0, username="root", batch_id=batch_id)
    nids_ev = _make_nids_event(
        ml_features={"flow_duration": 10.0, "total_fwd_packets": 900, "total_bwd_packets": 0},
        dst_port=4444,
        batch_id=batch_id,
    )

    db = InMemoryDetectionDB(events=[auth_ev, nids_ev])
    app.dependency_overrides[get_db] = lambda: db

    # 1. Missing ML model fallback: auth rules still run
    from app.services.detection import service as detect_service

    orig_detector = detect_service.NidsMLDetector
    detect_service.NidsMLDetector = lambda: orig_detector(model_path="does_not_exist.joblib")
    try:
        resp1 = client.post("/api/v1/detect/run", json={"batch_id": str(batch_id)})
    finally:
        detect_service.NidsMLDetector = orig_detector

    assert resp1.status_code == 200
    body1 = resp1.json()
    assert body1["ml_status"] == "unavailable"
    assert body1["ml_alerts_created"] == 0
    assert body1["rule_alerts_created"] == 1
    assert len(body1["warnings"]) == 1

    # 2. Re-run with real ML model: ML alert created, existing auth alert skipped as duplicate
    resp2 = client.post("/api/v1/detect/run", json={"batch_id": str(batch_id)})
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["ml_status"] == "loaded"
    assert body2["ml_alerts_created"] == 1
    assert body2["rule_alerts_created"] == 0
    assert body2["duplicates_skipped"] == 1

    # 3. Third run: all alerts skipped as duplicates
    resp3 = client.post("/api/v1/detect/run", json={"batch_id": str(batch_id)})
    assert resp3.status_code == 200
    body3 = resp3.json()
    assert body3["ml_alerts_created"] == 0
    assert body3["rule_alerts_created"] == 0
    assert body3["duplicates_skipped"] == 2

    # 4. Paginated alerts endpoint & limit validation
    alerts_resp = client.get("/api/v1/alerts?limit=10&offset=0")
    assert alerts_resp.status_code == 200
    assert alerts_resp.json()["total"] == 2

    bad_limit = client.get("/api/v1/alerts?limit=500")
    assert bad_limit.status_code == 422


def test_ml_detector_rejects_out_of_range_features_and_incompatible_model(client, tmp_path):
    neg_dur = _make_nids_event(
        ml_features={"flow_duration": -1.0, "total_fwd_packets": 10, "total_bwd_packets": 2},
        dst_port=443,
        src_port=50000,
    )
    neg_pkts = _make_nids_event(
        ml_features={"flow_duration": 10.0, "total_fwd_packets": -5, "total_bwd_packets": 2},
        dst_port=443,
        src_port=50000,
    )
    bad_port = _make_nids_event(
        ml_features={"flow_duration": 10.0, "total_fwd_packets": 10, "total_bwd_packets": 2},
        dst_port=70000,
        src_port=50000,
    )

    detector = NidsMLDetector()
    res = detector.evaluate([neg_dur, neg_pkts, bad_port])
    assert res.ml_status == "loaded"
    assert res.alerts == []
    assert res.skipped_events == 3

    # Train an isolated 4-feature dummy classifier to simulate accidental CIC-IDS2017 model loading
    import json as json_lib
    import joblib
    from sklearn.ensemble import RandomForestClassifier

    (tmp_path / "feature_schema.json").write_text(
        json_lib.dumps(
            {
                "model_name": "rf_nids_v1",
                "features": [
                    "flow_duration",
                    "total_fwd_packets",
                    "total_bwd_packets",
                    "dst_port",
                    "src_port",
                ],
                "target": "is_suspicious",
            }
        ),
        encoding="utf-8",
    )

    clf_4f = RandomForestClassifier(n_estimators=5, random_state=42)
    clf_4f.fit([[1.0, 2.0, 3.0, 80.0], [10.0, 20.0, 1.0, 4444.0]], [0, 1])
    bad_model_path = tmp_path / "wrong_4f.joblib"
    joblib.dump(clf_4f, bad_model_path)

    mismatch_detector = NidsMLDetector(model_path=bad_model_path, allowed_dir=tmp_path)
    valid_ev = _make_nids_event(
        ml_features={"flow_duration": 15.0, "total_fwd_packets": 900, "total_bwd_packets": 1},
        dst_port=4444,
        src_port=50000,
    )
    mismatch_res = mismatch_detector.evaluate([valid_ev])
    assert mismatch_res.ml_status == "unavailable"
    assert mismatch_res.alerts == []
    assert mismatch_res.skipped_events == 1
    assert "schema mismatch" in mismatch_res.warnings[0]

    meta_resp = client.get("/api/v1/detect/model")
    assert meta_resp.status_code == 200
    meta = meta_resp.json()
    assert meta["model_name"] == "rf_nids_v1"
    assert meta["training_data_origin"] == "synthetic_only"
    assert meta["duration_unit"] == "seconds"
    assert meta["expected_features"] == [
        "flow_duration",
        "total_fwd_packets",
        "total_bwd_packets",
        "dst_port",
        "src_port",
    ]
    assert meta["experimental_cicids2017_integrated"] is False
    assert meta["schema_verified"] is True


def test_alert_review_transitions_audit_history_filtering_and_rollback(client):
    batch_id = uuid4()
    t0 = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
    auth_ev = _make_auth_event(ts=t0, username="root", batch_id=batch_id)
    nids_ev = _make_nids_event(
        ml_features={"flow_duration": 12.0, "total_fwd_packets": 950, "total_bwd_packets": 1},
        dst_port=4444,
        src_port=55555,
        batch_id=batch_id,
    )
    db = InMemoryDetectionDB(events=[auth_ev, nids_ev])
    app.dependency_overrides[get_db] = lambda: db

    det = client.post("/api/v1/detect/run", json={"batch_id": str(batch_id)})
    assert det.status_code == 200
    assert len(db.alerts) == 2

    # 1. Default disposition is needs_review
    listed = client.get("/api/v1/alerts")
    assert listed.status_code == 200
    listed_body = listed.json()
    assert listed_body["total"] == 2
    assert listed_body["disposition_counts"] == {
        "true_positive": 0,
        "false_positive": 0,
        "needs_review": 2,
    }
    assert all(item["disposition"] == "needs_review" for item in listed_body["items"])
    assert all(item["reviewed_at"] is None for item in listed_body["items"])

    auth_alert_id = str([a.id for a in db.alerts if a.detector_type == "rule_auth"][0])
    ml_alert_id = str([a.id for a in db.alerts if a.detector_type == "ml_nids"][0])

    # 2. 404 on missing alert detail & review
    assert client.get(f"/api/v1/alerts/{uuid4()}").status_code == 404
    assert (
        client.patch(
            f"/api/v1/alerts/{uuid4()}/review",
            json={"disposition": "true_positive", "analyst_rationale": "Confirmed"},
        ).status_code
        == 404
    )

    # 3. 422 validation: missing/whitespace rationale for true_positive/false_positive, >2000 chars, invalid value
    assert (
        client.patch(
            f"/api/v1/alerts/{auth_alert_id}/review",
            json={"disposition": "true_positive", "analyst_rationale": "   "},
        ).status_code
        == 422
    )
    assert (
        client.patch(
            f"/api/v1/alerts/{auth_alert_id}/review",
            json={"disposition": "false_positive"},
        ).status_code
        == 422
    )
    assert (
        client.patch(
            f"/api/v1/alerts/{auth_alert_id}/review",
            json={"disposition": "true_positive", "analyst_rationale": "x" * 2001},
        ).status_code
        == 422
    )
    assert (
        client.patch(
            f"/api/v1/alerts/{auth_alert_id}/review",
            json={"disposition": "unknown_status", "analyst_rationale": "test"},
        ).status_code
        == 422
    )

    # 4. Valid transition: needs_review -> true_positive sets reviewed_at & creates 1 audit row
    r1 = client.patch(
        f"/api/v1/alerts/{auth_alert_id}/review",
        json={"disposition": "true_positive", "analyst_rationale": "  Confirmed unauthorized SSH attempt  "},
    )
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["disposition"] == "true_positive"
    assert b1["analyst_rationale"] == "Confirmed unauthorized SSH attempt"
    assert b1["reviewed_at"] is not None
    assert len(b1["review_history"]) == 1
    assert b1["review_history"][0]["previous_disposition"] == "needs_review"
    assert b1["review_history"][0]["new_disposition"] == "true_positive"
    assert b1["review_history"][0]["previous_rationale"] is None
    assert b1["review_history"][0]["new_rationale"] == "Confirmed unauthorized SSH attempt"
    assert b1["review_history"][0]["changed_at"] is not None
    first_reviewed_at = b1["reviewed_at"]

    # 5. No-op updates (exact or whitespace-trimmed equivalent) must NOT create an audit row or change reviewed_at
    r_noop = client.patch(
        f"/api/v1/alerts/{auth_alert_id}/review",
        json={"disposition": "true_positive", "analyst_rationale": "  Confirmed unauthorized SSH attempt  "},
    )
    assert r_noop.status_code == 200
    assert len(r_noop.json()["review_history"]) == 1
    assert r_noop.json()["reviewed_at"] == first_reviewed_at

    # Updating only rationale creates one new history entry with exact previous and new values
    r_rat_change = client.patch(
        f"/api/v1/alerts/{auth_alert_id}/review",
        json={"disposition": "true_positive", "analyst_rationale": "Confirmed SSH brute-force via 203.0.113.10"},
    )
    assert r_rat_change.status_code == 200
    rc_hist = r_rat_change.json()["review_history"]
    assert len(rc_hist) == 2
    assert rc_hist[1]["previous_disposition"] == "true_positive"
    assert rc_hist[1]["new_disposition"] == "true_positive"
    assert rc_hist[1]["previous_rationale"] == "Confirmed unauthorized SSH attempt"
    assert rc_hist[1]["new_rationale"] == "Confirmed SSH brute-force via 203.0.113.10"

    # 6. Transition true_positive -> false_positive -> needs_review clears reviewed_at
    r2 = client.patch(
        f"/api/v1/alerts/{ml_alert_id}/review",
        json={"disposition": "false_positive", "analyst_rationale": "Authorized vulnerability scanner"},
    )
    assert r2.status_code == 200
    assert r2.json()["reviewed_at"] is not None
    assert len(r2.json()["review_history"]) == 1

    r3 = client.patch(
        f"/api/v1/alerts/{ml_alert_id}/review",
        json={"disposition": "needs_review", "analyst_rationale": None},
    )
    assert r3.status_code == 200
    b3 = r3.json()
    assert b3["disposition"] == "needs_review"
    assert b3["reviewed_at"] is None
    assert [h["new_disposition"] for h in b3["review_history"]] == ["false_positive", "needs_review"]

    # Detail endpoint returns chronological history
    detail = client.get(f"/api/v1/alerts/{ml_alert_id}")
    assert detail.status_code == 200
    assert len(detail.json()["review_history"]) == 2

    # 7. Disposition filter + full-set counts independent of page limit & disposition filter
    filtered_tp = client.get("/api/v1/alerts?disposition=true_positive&limit=1&offset=0")
    assert filtered_tp.status_code == 200
    tp_body = filtered_tp.json()
    assert tp_body["total"] == 1
    assert len(tp_body["items"]) == 1
    assert tp_body["items"][0]["id"] == auth_alert_id
    assert tp_body["disposition_counts"] == {
        "true_positive": 1,
        "false_positive": 0,
        "needs_review": 1,
    }

    # Detector filter narrows disposition_counts consistently
    filtered_ml = client.get("/api/v1/alerts?detector_type=ml_nids&disposition=true_positive")
    assert filtered_ml.status_code == 200
    assert filtered_ml.json()["total"] == 0
    assert filtered_ml.json()["disposition_counts"] == {
        "true_positive": 0,
        "false_positive": 0,
        "needs_review": 1,
    }

    # 8. DB commit failure rolls back atomically without persisting partial state
    class FailingReviewDB(InMemoryDetectionDB):
        def commit(self) -> None:
            raise OperationalError("UPDATE alerts", {}, Exception("db write error"))

    fail_db = FailingReviewDB()
    fail_db.alerts = list(db.alerts)
    fail_db.review_history = list(db.review_history)
    app.dependency_overrides[get_db] = lambda: fail_db
    r_fail = client.patch(
        f"/api/v1/alerts/{ml_alert_id}/review",
        json={"disposition": "true_positive", "analyst_rationale": "Should roll back"},
    )
    assert r_fail.status_code == 503
    assert fail_db.rolled_back is True
    assert "db write error" not in r_fail.text


def test_ml_detector_rejects_unapproved_paths_without_calling_joblib_load(monkeypatch, tmp_path):
    from app.services.detection import ml_detector as ml_mod

    load_calls = {"count": 0}

    def forbid_load(*args, **kwargs):
        load_calls["count"] += 1
        raise AssertionError("joblib.load must not be called for unapproved or missing-schema paths!")

    monkeypatch.setattr(ml_mod.joblib, "load", forbid_load)

    outside_file = tmp_path / "nids_rf_v1.joblib"
    outside_file.write_bytes(b"placeholder")

    for bad_path in (
        outside_file,
        "../../outside/nids_rf_v1.joblib",
        "../ml/artifacts/nids_rf_cicids2017_binary.joblib",
    ):
        det = NidsMLDetector(model_path=bad_path)
        meta = det.get_model_metadata()
        assert meta["status"] == "unavailable"
        assert meta["schema_verified"] is False
        assert meta["warning"] == "ML model artifact is unavailable."

    assert load_calls["count"] == 0


def test_ml_detector_rejects_missing_corrupt_and_metadata_mismatched_artifacts(tmp_path):
    import json as json_lib
    import joblib
    from sklearn.linear_model import LogisticRegression

    valid_schema = {
        "model_name": "rf_nids_v1",
        "features": [
            "flow_duration",
            "total_fwd_packets",
            "total_bwd_packets",
            "dst_port",
            "src_port",
        ],
        "target": "is_suspicious",
    }
    model_path = tmp_path / "nids_rf_v1.joblib"

    # 1. Missing artifact -> safe unavailable
    det_missing = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    assert det_missing.get_model_metadata()["status"] == "unavailable"

    # 2. Empty file -> invalid
    model_path.write_bytes(b"")
    det_empty = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    assert det_empty.get_model_metadata()["status"] == "unavailable"

    # 3. Missing feature_schema.json -> rejected before joblib.load
    model_path.write_bytes(b"non-empty-placeholder")
    det_no_schema = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    meta_no_schema = det_no_schema.get_model_metadata()
    assert meta_no_schema["status"] == "unavailable"
    assert "schema" in (meta_no_schema["warning"] or "").lower()

    # 4. Metadata mismatch in metrics.json -> rejected before joblib.load
    schema_path = tmp_path / "feature_schema.json"
    metrics_path = tmp_path / "metrics.json"
    schema_path.write_text(json_lib.dumps(valid_schema), encoding="utf-8")
    metrics_path.write_text(
        json_lib.dumps({"model_name": "wrong_model", "dataset_type": "real", "algorithm": "MLP"}),
        encoding="utf-8",
    )
    det_bad_meta = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    assert det_bad_meta.get_model_metadata()["status"] == "unavailable"

    # 5. Corrupt/non-joblib bytes with valid metadata -> safe fallback
    metrics_path.write_text(
        json_lib.dumps(
            {
                "model_name": "rf_nids_v1",
                "dataset_type": "synthetic_only",
                "algorithm": "RandomForestClassifier",
            }
        ),
        encoding="utf-8",
    )
    model_path.write_bytes(b"corrupt-bytes-not-joblib")
    det_corrupt = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    assert det_corrupt.get_model_metadata()["status"] == "unavailable"

    # 6. Wrong estimator class (LogisticRegression instead of RandomForestClassifier) -> rejected
    lr = LogisticRegression()
    lr.fit([[1.0, 2.0, 3.0, 80.0, 50000.0], [10.0, 20.0, 1.0, 4444.0, 55555.0]], [0, 1])
    joblib.dump(lr, model_path)
    det_wrong_type = NidsMLDetector(model_path=model_path, allowed_dir=tmp_path)
    meta_wrong = det_wrong_type.get_model_metadata()
    assert meta_wrong["status"] == "unavailable"
    assert "estimator type" in (meta_wrong["warning"] or "").lower()
