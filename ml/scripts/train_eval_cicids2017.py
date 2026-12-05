"""Separate training and evaluation pipeline for CIC-IDS2017 NIDS flows.

This pipeline evaluates RandomForest models on preprocessed CIC-IDS2017 flows using
both explicit binary (`BENIGN` vs `ATTACK`) and multiclass evaluation modes.
It keeps separate artifacts (`*_cicids2017*`) and never overwrites the synthetic demo
model (`ml/artifacts/nids_rf_v1.joblib`), schema, or metrics.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import time
from typing import Any, Sequence

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from preprocess_cicids2017 import (
    CONFLICT_POLICIES,
    FEATURE_COLUMNS,
    SOURCE_TO_CANONICAL,
    UNMAPPABLE_SYNTHETIC_FEATURES,
    load_preprocessed_csv,
    preprocess_cicids2017_files,
)


ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_ARTIFACTS_DIR = ROOT_DIR / "ml" / "artifacts"

EVAL_MODES = ("binary", "multiclass", "both")
CLASS_WEIGHT_OPTIONS = ("balanced", "balanced_subsample", "none")
DATASET_KINDS = ("cicids2017_real", "fixture_test_only")

SYNTHETIC_PROTECTED_FILENAMES = {
    "nids_rf_v1.joblib",
    "feature_schema.json",
    "metrics.json",
}

FLOW_LEAKAGE_LIMITATION = (
    "CIC-IDS2017 MachineLearningCVE CSVs omit Flow ID, Source IP, Destination IP, "
    "Source Port, and Timestamp columns, preventing session/5-tuple or time-window "
    "group splitting. Exact feature-vector deduplication before splitting prevents "
    "identical-row memorization across splits, though correlated flows from the same "
    "capture session can still appear in both train and test."
)


def _records_to_xy(
    records: Sequence[dict[str, Any]],
    mode: str,
) -> tuple[np.ndarray, np.ndarray, list[str], dict[str, Any]]:
    """Build feature matrix X and encoded target y for binary or multiclass mode."""
    if not records:
        raise ValueError("Cannot evaluate on empty preprocessed records.")

    X = np.array(
        [[float(rec[col]) for col in FEATURE_COLUMNS] for rec in records],
        dtype=np.float64,
    )

    if mode == "binary":
        # Map 0 -> BENIGN, 1 -> ATTACK, keeping only classes actually observed.
        raw_ints = np.array([int(rec["binary_label"]) for rec in records], dtype=np.int64)
        present_ints = sorted(set(raw_ints.tolist()))
        int_to_name = {0: "BENIGN", 1: "ATTACK"}
        class_names = [int_to_name[i] for i in present_ints]
        attack_labels = sorted(
            {rec["label"] for rec in records if int(rec["binary_label"]) == 1}
        )
        # Re-index densely 0..k-1 if only 1 class exists, though validation requires >=2.
        remap = {orig: idx for idx, orig in enumerate(present_ints)}
        y = np.array([remap[val] for val in raw_ints], dtype=np.int64)
        extra = {"attack_labels_grouped": attack_labels}
        return X, y, class_names, extra

    if mode == "multiclass":
        raw_labels = [str(rec["label"]) for rec in records]
        class_names = sorted(set(raw_labels))
        label_to_idx = {name: idx for idx, name in enumerate(class_names)}
        y = np.array([label_to_idx[lbl] for lbl in raw_labels], dtype=np.int64)
        return X, y, class_names, {}

    raise ValueError(f"Unsupported evaluation mode: {mode!r}")


def _validate_stratified_split(
    y: np.ndarray,
    class_names: Sequence[str],
    test_size: float,
) -> None:
    """Validate that stratified train/test splitting is mathematically well-defined."""
    if len(class_names) < 2:
        raise ValueError(
            f"At least 2 distinct classes are required for evaluation; found {list(class_names)}."
        )
    if not (0.0 < test_size < 1.0):
        raise ValueError(f"test_size must be strictly between 0 and 1, got {test_size}.")

    counts = Counter(y.tolist())
    rare_classes = [
        (class_names[idx], counts[idx])
        for idx in sorted(counts.keys())
        if counts[idx] < 2
    ]
    if rare_classes:
        raise ValueError(
            "Stratified train/test split requires at least 2 samples per class; "
            f"classes with <2 samples: {rare_classes}"
        )


def _format_distribution(y: np.ndarray, class_names: Sequence[str]) -> dict[str, int]:
    """Count samples per class in deterministic label order."""
    counts = Counter(y.tolist())
    return {
        class_names[idx]: int(counts.get(idx, 0))
        for idx in range(len(class_names))
    }


def evaluate_single_mode(
    records: Sequence[dict[str, Any]],
    *,
    mode: str,
    dataset_kind: str = "cicids2017_real",
    test_size: float = 0.25,
    seed: int = 42,
    n_estimators: int = 150,
    max_depth: int | None = None,
    class_weight: str = "balanced",
    preprocess_summary: dict[str, Any] | None = None,
) -> tuple[RandomForestClassifier, dict[str, Any]]:
    """Split before fitting, train RandomForest, and compute evaluation metrics for one mode."""
    if mode not in ("binary", "multiclass"):
        raise ValueError(f"mode must be 'binary' or 'multiclass', got {mode!r}")
    if dataset_kind not in DATASET_KINDS:
        raise ValueError(f"dataset_kind must be one of {DATASET_KINDS}, got {dataset_kind!r}")
    if class_weight not in CLASS_WEIGHT_OPTIONS:
        raise ValueError(
            f"class_weight must be one of {CLASS_WEIGHT_OPTIONS}, got {class_weight!r}"
        )

    X, y, class_names, extra = _records_to_xy(records, mode=mode)
    _validate_stratified_split(y, class_names, test_size=test_size)

    # Leakage guard: perform train/test split strictly BEFORE any classifier fitting.
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=test_size,
        random_state=seed,
        stratify=y,
    )

    resolved_class_weight = None if class_weight == "none" else class_weight
    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        class_weight=resolved_class_weight,
        random_state=seed,
        n_jobs=-1,
    )
    fit_start = time.perf_counter()
    clf.fit(X_train, y_train)
    train_seconds = round(time.perf_counter() - fit_start, 4)

    infer_start = time.perf_counter()
    y_pred = clf.predict(X_test)
    infer_elapsed = time.perf_counter() - infer_start

    label_indices = list(range(len(class_names)))
    accuracy = float(accuracy_score(y_test, y_pred))
    p_macro, r_macro, f1_macro, _ = precision_recall_fscore_support(
        y_test, y_pred, labels=label_indices, average="macro", zero_division=0
    )
    p_weighted, r_weighted, f1_weighted, _ = precision_recall_fscore_support(
        y_test, y_pred, labels=label_indices, average="weighted", zero_division=0
    )

    report_dict = classification_report(
        y_test,
        y_pred,
        labels=label_indices,
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    per_class_metrics = {
        name: {
            "precision": round(float(report_dict[name]["precision"]), 4),
            "recall": round(float(report_dict[name]["recall"]), 4),
            "f1_score": round(float(report_dict[name]["f1-score"]), 4),
            "support": int(report_dict[name]["support"]),
        }
        for name in class_names
    }

    cm = confusion_matrix(y_test, y_pred, labels=label_indices)

    metrics_payload: dict[str, Any] = {
        "accuracy": round(accuracy, 4),
        "precision_macro": round(float(p_macro), 4),
        "recall_macro": round(float(r_macro), 4),
        "f1_macro": round(float(f1_macro), 4),
        "precision_weighted": round(float(p_weighted), 4),
        "recall_weighted": round(float(r_weighted), 4),
        "f1_weighted": round(float(f1_weighted), 4),
        "per_class": per_class_metrics,
        "confusion_matrix": {
            "labels": class_names,
            "matrix": cm.tolist(),
        },
    }

    if mode == "binary" and "ATTACK" in class_names:
        attack_idx = class_names.index("ATTACK")
        p_cls, r_cls, f1_cls, _ = precision_recall_fscore_support(
            y_test, y_pred, labels=[attack_idx], average=None, zero_division=0
        )
        metrics_payload["precision_attack"] = round(float(p_cls[0]), 4)
        metrics_payload["recall_attack"] = round(float(r_cls[0]), 4)
        metrics_payload["f1_attack"] = round(float(f1_cls[0]), 4)

        if len(set(y_test.tolist())) == 2 and hasattr(clf, "predict_proba"):
            proba = clf.predict_proba(X_test)[:, attack_idx]
            metrics_payload["roc_auc"] = round(float(roc_auc_score(y_test, proba)), 4)

    dedup_flag = (
        bool(preprocess_summary.get("duplicates", {}).get("deduplicate_exact"))
        if preprocess_summary
        else None
    )
    conflict_policy = (
        preprocess_summary.get("duplicates", {}).get("conflict_policy")
        if preprocess_summary
        else None
    )

    result = {
        "model_name": f"rf_cicids2017_{mode}_v1",
        "mode": mode,
        "dataset_kind": dataset_kind,
        "is_fixture": dataset_kind == "fixture_test_only",
        "coverage_note": (
            "Metrics reflect only the classes actually present in the evaluated CSV subset."
        ),
        "classes_present": class_names,
        **extra,
        "features": FEATURE_COLUMNS,
        "source_column_mapping": SOURCE_TO_CANONICAL,
        "unmappable_synthetic_features": UNMAPPABLE_SYNTHETIC_FEATURES,
        "class_distribution": {
            "total": _format_distribution(y, class_names),
            "train": _format_distribution(y_train, class_names),
            "test": _format_distribution(y_test, class_names),
        },
        "split_strategy": {
            "method": "stratified_holdout_train_test_split",
            "test_size": test_size,
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "random_state": seed,
            "deduplicated_exact_before_split": dedup_flag,
            "conflict_policy": conflict_policy,
            "flow_level_leakage_limitation": FLOW_LEAKAGE_LIMITATION,
        },
        "model_config": {
            "algorithm": "RandomForestClassifier",
            "n_estimators": n_estimators,
            "max_depth": max_depth,
            "class_weight": class_weight,
            "random_state": seed,
            "train_seconds": train_seconds,
        },
        "metrics": metrics_payload,
        "inference_benchmark": {
            "test_samples": int(len(X_test)),
            "total_ms": round(infer_elapsed * 1000.0, 3),
            "per_sample_us": round((infer_elapsed * 1_000_000.0) / max(len(X_test), 1), 3),
        },
    }
    if preprocess_summary is not None:
        result["preprocessing"] = {
            "files_read": preprocess_summary.get("files_read", []),
            "row_counts": preprocess_summary.get("row_counts", {}),
            "duplicates": {
                k: v
                for k, v in preprocess_summary.get("duplicates", {}).items()
                if k != "conflict_examples"
            },
            "sampling": preprocess_summary.get("sampling", {}),
        }
    return clf, result


def save_cicids2017_artifacts(
    artifacts_dir: Path,
    *,
    models_by_mode: dict[str, RandomForestClassifier],
    results_by_mode: dict[str, dict[str, Any]],
    preprocess_summary: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Save separate CIC-IDS2017 model, schema, and metrics artifacts."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}

    schema_path = artifacts_dir / "feature_schema_cicids2017.json"
    schema_payload = {
        "schema_name": "cicids2017_flow_4f_v1",
        "features": FEATURE_COLUMNS,
        "source_column_mapping": SOURCE_TO_CANONICAL,
        "unmappable_synthetic_features": UNMAPPABLE_SYNTHETIC_FEATURES,
        "binary_target": "BENIGN (0) vs ATTACK (1)",
        "multiclass_target": "Cleaned CIC-IDS2017 Label",
        "duration_unit": "microseconds (as exported by CICFlowMeter)",
    }
    schema_path.write_text(json.dumps(schema_payload, indent=2), encoding="utf-8")
    written["feature_schema"] = schema_path

    for mode, clf in models_by_mode.items():
        model_path = artifacts_dir / f"nids_rf_cicids2017_{mode}.joblib"
        if model_path.name in SYNTHETIC_PROTECTED_FILENAMES:
            raise RuntimeError(f"Refusing to overwrite synthetic artifact: {model_path}")
        joblib.dump(clf, model_path)
        written[f"model_{mode}"] = model_path

        mode_metrics_path = artifacts_dir / f"metrics_cicids2017_{mode}.json"
        mode_metrics_path.write_text(
            json.dumps(results_by_mode[mode], indent=2), encoding="utf-8"
        )
        written[f"metrics_{mode}"] = mode_metrics_path

    combined_path = artifacts_dir / "metrics_cicids2017.json"
    sample_result = next(iter(results_by_mode.values()))
    combined_payload = {
        "pipeline": "cicids2017_separate_evaluation",
        "dataset_kind": sample_result["dataset_kind"],
        "is_fixture": sample_result["is_fixture"],
        "features": FEATURE_COLUMNS,
        "preprocessing": preprocess_summary,
        "modes": results_by_mode,
    }
    combined_path.write_text(json.dumps(combined_payload, indent=2), encoding="utf-8")
    written["metrics_combined"] = combined_path
    return written


def run_evaluation(
    *,
    input_paths: Sequence[Path] | None = None,
    preprocessed_csv: Path | None = None,
    summary_json: Path | None = None,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    mode: str = "both",
    dataset_kind: str = "cicids2017_real",
    deduplicate_exact: bool = True,
    conflict_policy: str = "quarantine",
    max_rows: int | None = None,
    test_size: float = 0.25,
    seed: int = 42,
    n_estimators: int = 150,
    max_depth: int | None = None,
    class_weight: str = "balanced",
) -> tuple[dict[str, dict[str, Any]], dict[str, Path]]:
    """Run preprocessing (if raw inputs given) plus binary/multiclass evaluation."""
    if mode not in EVAL_MODES:
        raise ValueError(f"mode must be one of {EVAL_MODES}, got {mode!r}")

    if preprocessed_csv is not None:
        records = load_preprocessed_csv(preprocessed_csv)
        preprocess_summary = (
            json.loads(summary_json.read_text(encoding="utf-8"))
            if summary_json is not None and summary_json.exists()
            else None
        )
    elif input_paths:
        records, preprocess_summary, _conflicts = preprocess_cicids2017_files(
            input_paths,
            deduplicate_exact=deduplicate_exact,
            conflict_policy=conflict_policy,
            max_rows=max_rows,
            seed=seed,
        )
    else:
        raise ValueError("Provide either input_paths or preprocessed_csv.")

    modes_to_run = ["binary", "multiclass"] if mode == "both" else [mode]
    models_by_mode: dict[str, RandomForestClassifier] = {}
    results_by_mode: dict[str, dict[str, Any]] = {}

    for active_mode in modes_to_run:
        clf, result = evaluate_single_mode(
            records,
            mode=active_mode,
            dataset_kind=dataset_kind,
            test_size=test_size,
            seed=seed,
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight=class_weight,
            preprocess_summary=preprocess_summary,
        )
        models_by_mode[active_mode] = clf
        results_by_mode[active_mode] = result

    written = save_cicids2017_artifacts(
        artifacts_dir,
        models_by_mode=models_by_mode,
        results_by_mode=results_by_mode,
        preprocess_summary=preprocess_summary,
    )
    return results_by_mode, written


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Train and evaluate RandomForest models on CIC-IDS2017 flows."
    )
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--input",
        nargs="+",
        type=Path,
        help="Raw CIC-IDS2017 CSV file(s) or directory.",
    )
    source_group.add_argument(
        "--preprocessed-csv",
        type=Path,
        help="Previously preprocessed CSV produced by preprocess_cicids2017.py.",
    )
    parser.add_argument(
        "--summary-json",
        type=Path,
        default=None,
        help="Optional preprocessing summary JSON when using --preprocessed-csv.",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=DEFAULT_ARTIFACTS_DIR,
        help="Directory to write separate *_cicids2017* artifacts.",
    )
    parser.add_argument(
        "--mode",
        choices=EVAL_MODES,
        default="both",
        help="Evaluation mode: binary, multiclass, or both.",
    )
    parser.add_argument(
        "--is-fixture",
        action="store_true",
        help="Mark output artifacts as fixture_test_only instead of real CIC-IDS2017 evaluation.",
    )
    parser.add_argument(
        "--no-deduplicate-exact",
        action="store_true",
        help="Disable exact duplicate removal during preprocessing.",
    )
    parser.add_argument(
        "--conflict-policy",
        choices=CONFLICT_POLICIES,
        default="quarantine",
        help="Conflicting-label duplicate handling policy when reading raw CSVs.",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Optional stratified row cap after preprocessing raw CSVs.",
    )
    parser.add_argument(
        "--test-size",
        type=float,
        default=0.25,
        help="Fraction of data reserved for stratified holdout testing.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for split, sampling, and RandomForest training.",
    )
    parser.add_argument(
        "--n-estimators",
        type=int,
        default=150,
        help="Number of trees in RandomForestClassifier.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=None,
        help="Optional max_depth for RandomForestClassifier.",
    )
    parser.add_argument(
        "--class-weight",
        choices=CLASS_WEIGHT_OPTIONS,
        default="balanced",
        help="Class weighting strategy passed to RandomForestClassifier.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    dataset_kind = "fixture_test_only" if args.is_fixture else "cicids2017_real"
    results_by_mode, written = run_evaluation(
        input_paths=args.input,
        preprocessed_csv=args.preprocessed_csv,
        summary_json=args.summary_json,
        artifacts_dir=args.artifacts_dir,
        mode=args.mode,
        dataset_kind=dataset_kind,
        deduplicate_exact=not args.no_deduplicate_exact,
        conflict_policy=args.conflict_policy,
        max_rows=args.max_rows,
        test_size=args.test_size,
        seed=args.seed,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        class_weight=args.class_weight,
    )
    for active_mode, payload in results_by_mode.items():
        m = payload["metrics"]
        print(
            f"[{active_mode}] dataset_kind={payload['dataset_kind']} "
            f"classes={payload['classes_present']} "
            f"accuracy={m['accuracy']} f1_macro={m['f1_macro']} f1_weighted={m['f1_weighted']}"
        )
    for label, path in sorted(written.items()):
        print(f"Saved {label}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
