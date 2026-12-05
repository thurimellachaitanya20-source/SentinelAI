"""Isolated fixture tests for the separate CIC-IDS2017 preprocessing and evaluation scripts.

IMPORTANT: All data in this test module consists of small in-memory/temp-dir test fixtures
explicitly tagged `dataset_kind="fixture_test_only"`. Results from these tests validate
pipeline behavior only and must NEVER be reported as real CIC-IDS2017 benchmark metrics.
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import sys

import joblib
import pytest


REPO_ROOT = Path(__file__).resolve().parents[2]
ML_SCRIPTS_DIR = REPO_ROOT / "ml" / "scripts"
if str(ML_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(ML_SCRIPTS_DIR))

import preprocess_cicids2017 as prep  # noqa: E402
import train_eval_cicids2017 as train_eval  # noqa: E402


# Leading whitespace mirrors real CIC-IDS2017 MachineLearningCVE CSV exports.
CIC_RAW_HEADERS = [
    " Destination Port",
    " Flow Duration",
    " Total Fwd Packets",
    " Total Backward Packets",
    " Flow Bytes/s",
    " Label",
]


def _write_fixture_csv(path: Path, rows: list[list[object]]) -> Path:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(CIC_RAW_HEADERS)
        writer.writerows(rows)
    return path


def _build_fixture_rows() -> list[list[object]]:
    """Build deterministic fixture rows covering invalid inputs, duplicates, and 3 classes."""
    rows: list[list[object]] = []

    # Invalid rows that must be dropped and accurately counted by reason.
    rows.append([80, 1000, 2, 2, 100.0, "   "])  # missing_label
    rows.append(["abc", 1000, 2, 2, 100.0, "BENIGN"])  # non_numeric
    rows.append([80, "Infinity", 2, 2, 100.0, "BENIGN"])  # non_finite (Infinity)
    rows.append([80, "NaN", 2, 2, 100.0, "BENIGN"])  # non_finite (NaN)
    rows.append([80, -5, 2, 2, 100.0, "BENIGN"])  # negative_flow_duration
    rows.append([70000, 1000, 2, 2, 100.0, "BENIGN"])  # invalid_dst_port (>65535)
    rows.append([80.5, 1000, 2, 2, 100.0, "BENIGN"])  # invalid_dst_port (non-integer)

    # Exact duplicate non-conflicting pair (appears 3 times -> 2 exact duplicates removed).
    for _ in range(3):
        rows.append([443, 12000, 6, 5, 500.0, "BENIGN"])

    # Conflicting-label feature vector (same 4 features labeled as BENIGN x2 and PortScan x1).
    rows.append([8080, 999, 1, 1, 200.0, "BENIGN"])
    rows.append([8080, 999, 1, 1, 200.0, "BENIGN"])
    rows.append([8080, 999, 1, 1, 200.0, "PortScan"])

    # Clean distinct fixture samples across 3 classes (subset only; not full CIC-IDS2017).
    for i in range(12):
        rows.append([443 + i, 5000 + i * 150, 4 + (i % 3), 4 + (i % 2), 300.0, "BENIGN"])
    for i in range(8):
        rows.append([80, 900000 + i * 25000, 20 + i, 1, 8000.0, "DoS Hulk"])
    for i in range(8):
        rows.append([2000 + i, 150 + i * 10, 1, 0, 10.0, "PortScan"])

    return rows


def test_preprocess_cicids2017_validation_and_duplicate_conflict_reporting(tmp_path: Path) -> None:
    csv_path = _write_fixture_csv(tmp_path / "fixture_day.csv", _build_fixture_rows())

    records, summary, conflicts = prep.preprocess_cicids2017_files(
        [csv_path],
        deduplicate_exact=True,
        conflict_policy="quarantine",
    )

    assert summary["feature_columns"] == prep.FEATURE_COLUMNS
    assert "src_port" in summary["unmappable_synthetic_features"]

    row_counts = summary["row_counts"]
    assert row_counts["total_rows_read"] == 41
    assert row_counts["dropped_invalid_total"] == 7
    assert row_counts["dropped_by_reason"] == {
        "missing_label": 1,
        "non_numeric": 1,
        "non_finite": 2,
        "negative_flow_duration": 1,
        "negative_packet_count": 0,
        "invalid_dst_port": 2,
    }
    assert row_counts["valid_rows_before_dedup"] == 34

    dups = summary["duplicates"]
    assert dups["exact_duplicate_rows_non_conflicting"] == 2
    assert dups["exact_duplicate_rows_within_conflicts"] == 1
    assert dups["exact_duplicate_rows_detected_total"] == 3
    assert dups["exact_duplicate_rows_removed"] == 2
    assert dups["conflict_policy"] == "quarantine"
    assert dups["conflicting_feature_vectors"] == 1
    assert dups["conflicting_rows_total"] == 3
    assert dups["quarantined_conflict_rows_before_dedup"] == 3

    assert len(conflicts) == 1
    assert conflicts[0]["features"]["dst_port"] == 8080
    assert conflicts[0]["label_counts"] == {"BENIGN": 2, "PortScan": 1}
    assert conflicts[0]["source_files"] == ["fixture_day.csv"]

    # Retained = 1 deduplicated 443 BENIGN + 12 BENIGN + 8 DoS Hulk + 8 PortScan = 29
    assert row_counts["rows_retained_final"] == 29
    assert len(records) == 29
    assert summary["class_distribution"] == {"BENIGN": 13, "DoS Hulk": 8, "PortScan": 8}
    assert summary["binary_distribution"] == {"BENIGN": 13, "ATTACK": 16}


def test_preprocess_conflict_policies_keep_all_and_fail(tmp_path: Path) -> None:
    csv_path = _write_fixture_csv(tmp_path / "fixture_conflicts.csv", _build_fixture_rows())

    kept_records, kept_summary, kept_conflicts = prep.preprocess_cicids2017_files(
        [csv_path],
        deduplicate_exact=True,
        conflict_policy="keep_all",
    )
    assert len(kept_conflicts) == 1
    assert kept_summary["duplicates"]["conflict_policy"] == "keep_all"
    assert kept_summary["duplicates"]["exact_duplicate_rows_removed"] == 3
    # 29 non-conflicting unique + 2 distinct conflicting (8080 BENIGN & 8080 PortScan) = 31
    assert len(kept_records) == 31

    with pytest.raises(ValueError, match="conflicting-label feature vectors"):
        prep.preprocess_cicids2017_files([csv_path], conflict_policy="fail")


def test_preprocess_label_normalization_and_max_rows_sampling(tmp_path: Path) -> None:
    rows = [
        [80, 1000 + i, 2, 1, 50.0, "BENIGN"] for i in range(10)
    ] + [
        [80, 5000 + i, 5, 2, 70.0, "Web Attack \ufffd Brute Force"] for i in range(10)
    ]
    csv_path = _write_fixture_csv(tmp_path / "fixture_web.csv", rows)

    records, summary, _ = prep.preprocess_cicids2017_files(
        [csv_path],
        max_rows=10,
        seed=42,
    )
    assert len(records) == 10
    assert summary["sampling"]["sampling_applied"] is True
    assert summary["sampling"]["sampled_out_rows"] == 10
    assert summary["class_distribution"] == {
        "BENIGN": 5,
        "Web Attack - Brute Force": 5,
    }


def test_train_eval_cicids2017_binary_and_multiclass_fixture_isolation(tmp_path: Path) -> None:
    csv_path = _write_fixture_csv(tmp_path / "fixture_eval.csv", _build_fixture_rows())
    artifacts_dir = tmp_path / "cicids_artifacts"

    # Snapshot synthetic model digest to prove the real-dataset pipeline never modifies it.
    synthetic_model_path = REPO_ROOT / "ml" / "artifacts" / "nids_rf_v1.joblib"
    synthetic_metrics_path = REPO_ROOT / "ml" / "artifacts" / "metrics.json"
    model_digest_before = hashlib.sha256(synthetic_model_path.read_bytes()).hexdigest()
    metrics_digest_before = hashlib.sha256(synthetic_metrics_path.read_bytes()).hexdigest()

    results, written = train_eval.run_evaluation(
        input_paths=[csv_path],
        artifacts_dir=artifacts_dir,
        mode="both",
        dataset_kind="fixture_test_only",
        test_size=0.3,
        seed=42,
        n_estimators=25,
    )

    assert set(results.keys()) == {"binary", "multiclass"}

    binary_res = results["binary"]
    assert binary_res["dataset_kind"] == "fixture_test_only"
    assert binary_res["is_fixture"] is True
    assert binary_res["classes_present"] == ["BENIGN", "ATTACK"]
    assert binary_res["attack_labels_grouped"] == ["DoS Hulk", "PortScan"]
    assert binary_res["split_strategy"]["train_samples"] + binary_res["split_strategy"]["test_samples"] == 29
    assert "MachineLearningCVE CSVs omit" in binary_res["split_strategy"]["flow_level_leakage_limitation"]
    assert set(binary_res["metrics"]["per_class"].keys()) == {"BENIGN", "ATTACK"}
    assert len(binary_res["metrics"]["confusion_matrix"]["matrix"]) == 2
    assert "precision_attack" in binary_res["metrics"]
    assert "roc_auc" in binary_res["metrics"]

    multi_res = results["multiclass"]
    assert multi_res["dataset_kind"] == "fixture_test_only"
    assert multi_res["classes_present"] == ["BENIGN", "DoS Hulk", "PortScan"]
    assert set(multi_res["metrics"]["per_class"].keys()) == {"BENIGN", "DoS Hulk", "PortScan"}
    assert multi_res["metrics"]["confusion_matrix"]["labels"] == ["BENIGN", "DoS Hulk", "PortScan"]
    assert len(multi_res["metrics"]["confusion_matrix"]["matrix"]) == 3

    # Verify isolated artifacts exist, load cleanly, and never collide with synthetic artifacts.
    assert (artifacts_dir / "feature_schema_cicids2017.json").exists()
    assert (artifacts_dir / "nids_rf_cicids2017_binary.joblib").exists()
    assert (artifacts_dir / "nids_rf_cicids2017_multiclass.joblib").exists()
    assert (artifacts_dir / "metrics_cicids2017.json").exists()
    assert not (artifacts_dir / "nids_rf_v1.joblib").exists()
    assert not (artifacts_dir / "metrics.json").exists()

    loaded_clf = joblib.load(written["model_binary"])
    preds = loaded_clf.predict([[443.0, 6.0, 5.0, 443.0]])
    assert len(preds) == 1

    combined = json.loads((artifacts_dir / "metrics_cicids2017.json").read_text(encoding="utf-8"))
    assert combined["is_fixture"] is True
    assert combined["dataset_kind"] == "fixture_test_only"

    # Synthetic runtime demo artifacts remain byte-identical.
    assert hashlib.sha256(synthetic_model_path.read_bytes()).hexdigest() == model_digest_before
    assert hashlib.sha256(synthetic_metrics_path.read_bytes()).hexdigest() == metrics_digest_before


def test_train_eval_rejects_single_class_or_rare_class_for_stratified_split(tmp_path: Path) -> None:
    single_class_csv = _write_fixture_csv(
        tmp_path / "fixture_single.csv",
        [[80, 1000 + i, 2, 1, 10.0, "BENIGN"] for i in range(6)],
    )
    with pytest.raises(ValueError, match="At least 2 distinct classes"):
        train_eval.run_evaluation(
            input_paths=[single_class_csv],
            artifacts_dir=tmp_path / "out1",
            mode="binary",
            dataset_kind="fixture_test_only",
        )

    rare_class_csv = _write_fixture_csv(
        tmp_path / "fixture_rare.csv",
        [[80, 1000 + i, 2, 1, 10.0, "BENIGN"] for i in range(6)]
        + [[22, 500, 1, 0, 5.0, "SSH-Patator"]],
    )
    with pytest.raises(ValueError, match="at least 2 samples per class"):
        train_eval.run_evaluation(
            input_paths=[rare_class_csv],
            artifacts_dir=tmp_path / "out2",
            mode="multiclass",
            dataset_kind="fixture_test_only",
        )
