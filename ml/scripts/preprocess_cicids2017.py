"""Standalone preprocessing pipeline for CIC-IDS2017 MachineLearningCVE CSV files.

This module intentionally stays separate from `ml/scripts/train_nids_rf.py` and the
synthetic `rf_nids_v1` artifact used by the runtime demo detector.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import json
import math
from pathlib import Path
import random
from typing import Any, Sequence


ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_PROCESSED_CSV = ROOT_DIR / "data" / "cicids2017" / "processed" / "cicids2017_clean.csv"
DEFAULT_SUMMARY_JSON = ROOT_DIR / "ml" / "artifacts" / "preprocess_summary_cicids2017.json"
DEFAULT_CONFLICTS_JSON = ROOT_DIR / "ml" / "artifacts" / "preprocess_conflicts_cicids2017.json"

FEATURE_COLUMNS = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "dst_port",
]

# Exact stripped column headers in CIC-IDS2017 MachineLearningCVE CSV exports.
SOURCE_TO_CANONICAL = {
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_bwd_packets",
    "Destination Port": "dst_port",
}
LABEL_COLUMN = "Label"

REQUIRED_SOURCE_COLUMNS = tuple(SOURCE_TO_CANONICAL.keys()) + (LABEL_COLUMN,)

UNMAPPABLE_SYNTHETIC_FEATURES = {
    "src_port": (
        "CIC-IDS2017 MachineLearningCVE CSV files omit Source Port and 5-tuple flow "
        "identifiers (Flow ID / Src IP / Dst IP / Timestamp), so src_port cannot be mapped."
    )
}

CONFLICT_POLICIES = ("quarantine", "keep_all", "fail")


def discover_csv_files(inputs: Sequence[Path]) -> list[Path]:
    """Resolve input files and directories into a sorted list of CSV paths."""
    discovered: list[Path] = []
    seen: set[Path] = set()
    for raw_path in inputs:
        path = raw_path.resolve()
        if not path.exists():
            raise FileNotFoundError(f"Input path does not exist: {raw_path}")
        if path.is_dir():
            candidates = sorted(p for p in path.rglob("*.csv") if p.is_file())
            if not candidates:
                raise ValueError(f"No CSV files found under directory: {raw_path}")
            for candidate in candidates:
                if candidate not in seen:
                    seen.add(candidate)
                    discovered.append(candidate)
        else:
            if path.suffix.lower() != ".csv":
                raise ValueError(f"Expected a .csv file, got: {raw_path}")
            if path not in seen:
                seen.add(path)
                discovered.append(path)
    if not discovered:
        raise ValueError("No CSV input files provided.")
    return discovered


def normalize_label(raw_label: str) -> str:
    """Clean whitespace and common CIC-IDS2017 dash encoding artifacts in Label."""
    cleaned = raw_label.strip()
    if not cleaned:
        return ""
    # Replace mojibake replacement chars / en-dash / em-dash from Windows-1252 exports.
    for dash_char in ("\ufffd", "\u2013", "\u2014"):
        cleaned = cleaned.replace(dash_char, "-")
    return " ".join(cleaned.split())


def is_benign_label(label: str) -> bool:
    """Return True when a cleaned label represents benign traffic."""
    return label.strip().upper() == "BENIGN"


def _parse_validated_row(
    stripped_row: dict[str, str],
) -> tuple[tuple[float, float, float, float] | None, str | None, str | None]:
    """Validate and parse one CIC-IDS2017 row into (feature_tuple, label, drop_reason)."""
    label = normalize_label(stripped_row.get(LABEL_COLUMN, ""))
    if not label:
        return None, None, "missing_label"

    parsed: dict[str, float] = {}
    for source_col, canonical_col in SOURCE_TO_CANONICAL.items():
        raw_val = (stripped_row.get(source_col) or "").strip()
        if not raw_val:
            return None, None, "non_numeric"
        try:
            num = float(raw_val)
        except ValueError:
            return None, None, "non_numeric"
        if not math.isfinite(num):
            return None, None, "non_finite"
        parsed[canonical_col] = num

    if parsed["flow_duration"] < 0:
        return None, None, "negative_flow_duration"

    if (
        parsed["total_fwd_packets"] < 0
        or parsed["total_bwd_packets"] < 0
    ):
        return None, None, "negative_packet_count"

    dst_port = parsed["dst_port"]
    if dst_port < 0 or dst_port > 65535 or not dst_port.is_integer():
        return None, None, "invalid_dst_port"

    feature_tuple = (
        float(parsed["flow_duration"]),
        float(parsed["total_fwd_packets"]),
        float(parsed["total_bwd_packets"]),
        float(int(dst_port)),
    )
    return feature_tuple, label, None


def _stratified_sample_records(
    records: list[dict[str, Any]],
    max_rows: int,
    seed: int,
) -> list[dict[str, Any]]:
    """Deterministically downsample records while preserving class distribution."""
    if max_rows <= 0:
        raise ValueError("max_rows must be positive when specified.")
    if len(records) <= max_rows:
        return list(records)

    rng = random.Random(seed)
    by_label: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        by_label[rec["label"]].append(rec)

    total = len(records)
    allocations: dict[str, int] = {}
    remainders: list[tuple[float, str]] = []
    assigned = 0

    for label in sorted(by_label.keys()):
        exact_quota = (len(by_label[label]) / total) * max_rows
        base = int(math.floor(exact_quota))
        if base == 0 and max_rows >= len(by_label):
            base = 1
        base = min(base, len(by_label[label]))
        allocations[label] = base
        assigned += base
        remainders.append((exact_quota - base, label))

    # Adjust allocations if initial floor/min assignment went over/under max_rows.
    while assigned > max_rows:
        reducible = [lbl for lbl, count in sorted(allocations.items()) if count > 1]
        if not reducible:
            reducible = [lbl for lbl, count in sorted(allocations.items()) if count > 0]
        target = max(reducible, key=lambda lbl: allocations[lbl])
        allocations[target] -= 1
        assigned -= 1

    if assigned < max_rows:
        for _, label in sorted(remainders, reverse=True):
            if assigned >= max_rows:
                break
            if allocations[label] < len(by_label[label]):
                allocations[label] += 1
                assigned += 1

    sampled: list[dict[str, Any]] = []
    for label in sorted(by_label.keys()):
        group = list(by_label[label])
        rng.shuffle(group)
        sampled.extend(group[: allocations[label]])

    rng.shuffle(sampled)
    return sampled


def preprocess_cicids2017_files(
    inputs: Sequence[Path],
    *,
    deduplicate_exact: bool = True,
    conflict_policy: str = "quarantine",
    max_rows: int | None = None,
    seed: int = 42,
    max_conflict_examples: int = 25,
) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    """Preprocess one or more CIC-IDS2017 MachineLearningCVE CSV files.

    Returns:
        records: Clean rows ready for train/test splitting and modeling.
        summary: Detailed preprocessing, drop-reason, duplicate, and conflict audit.
        conflict_records: Explicit breakdown of conflicting-label feature vectors.
    """
    if conflict_policy not in CONFLICT_POLICIES:
        raise ValueError(
            f"Unsupported conflict_policy={conflict_policy!r}; expected one of {CONFLICT_POLICIES}."
        )

    csv_files = discover_csv_files(inputs)
    drop_counts: Counter[str] = Counter()
    total_rows_read = 0
    valid_rows_before_dedup = 0

    # Track exact occurrence order and label distributions per 4-feature vector.
    feature_label_counts: dict[tuple[float, float, float, float], Counter[str]] = defaultdict(Counter)
    feature_source_files: dict[tuple[float, float, float, float], set[str]] = defaultdict(set)
    ordered_valid_entries: list[tuple[tuple[float, float, float, float], str, str]] = []

    for csv_path in csv_files:
        # CIC-IDS2017 CSVs occasionally contain Windows-1252 bytes; errors="replace" prevents crashes
        # and normalize_label cleans replacement characters deterministically.
        with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise ValueError(f"CSV file has no header row: {csv_path}")

            stripped_fieldnames = [col.strip() for col in reader.fieldnames if col is not None]
            missing_cols = [col for col in REQUIRED_SOURCE_COLUMNS if col not in stripped_fieldnames]
            if missing_cols:
                raise ValueError(
                    f"CSV {csv_path.name} is missing required CIC-IDS2017 columns: {missing_cols}"
                )

            for raw_row in reader:
                total_rows_read += 1
                stripped_row = {
                    k.strip(): (v if v is not None else "")
                    for k, v in raw_row.items()
                    if k is not None
                }
                features, label, drop_reason = _parse_validated_row(stripped_row)
                if drop_reason is not None or features is None or label is None:
                    drop_counts[drop_reason or "invalid"] += 1
                    continue

                valid_rows_before_dedup += 1
                feature_label_counts[features][label] += 1
                feature_source_files[features].add(csv_path.name)
                ordered_valid_entries.append((features, label, csv_path.name))

    conflicting_vectors = {
        feat for feat, counts in feature_label_counts.items() if len(counts) > 1
    }

    conflict_records: list[dict[str, Any]] = []
    conflicting_rows_total = 0
    exact_duplicates_within_conflicts = 0
    exact_duplicates_non_conflicting = 0

    for feat, counts in feature_label_counts.items():
        if feat in conflicting_vectors:
            total_occ = sum(counts.values())
            conflicting_rows_total += total_occ
            exact_duplicates_within_conflicts += sum(c - 1 for c in counts.values() if c > 1)
            conflict_records.append(
                {
                    "features": {
                        "flow_duration": feat[0],
                        "total_fwd_packets": feat[1],
                        "total_bwd_packets": feat[2],
                        "dst_port": int(feat[3]),
                    },
                    "total_occurrences": total_occ,
                    "label_counts": dict(sorted(counts.items())),
                    "source_files": sorted(feature_source_files[feat]),
                }
            )
        else:
            only_count = next(iter(counts.values()))
            if only_count > 1:
                exact_duplicates_non_conflicting += only_count - 1

    conflict_records.sort(key=lambda item: (-item["total_occurrences"], item["features"]["dst_port"]))

    if conflict_policy == "fail" and conflict_records:
        sample_labels = [rec["label_counts"] for rec in conflict_records[:3]]
        raise ValueError(
            f"Detected {len(conflict_records)} conflicting-label feature vectors "
            f"({conflicting_rows_total} rows) with conflict_policy='fail'. "
            f"Examples: {sample_labels}"
        )

    seen_exact_pairs: set[tuple[tuple[float, float, float, float], str]] = set()
    retained_records: list[dict[str, Any]] = []
    exact_duplicate_rows_removed = 0
    quarantined_conflict_rows_before_dedup = 0
    quarantined_conflict_pairs_after_dedup = 0

    for feat, label, _source_name in ordered_valid_entries:
        is_conflict = feat in conflicting_vectors
        if is_conflict and conflict_policy == "quarantine":
            quarantined_conflict_rows_before_dedup += 1
            continue

        pair = (feat, label)
        if deduplicate_exact:
            if pair in seen_exact_pairs:
                exact_duplicate_rows_removed += 1
                continue
            seen_exact_pairs.add(pair)

        retained_records.append(
            {
                "flow_duration": feat[0],
                "total_fwd_packets": feat[1],
                "total_bwd_packets": feat[2],
                "dst_port": int(feat[3]),
                "label": label,
                "binary_label": 0 if is_benign_label(label) else 1,
            }
        )

    if conflict_policy == "quarantine":
        quarantined_conflict_pairs_after_dedup = sum(
            len(feature_label_counts[feat]) for feat in conflicting_vectors
        )

    rows_after_dedup_and_conflict = len(retained_records)
    sampling_applied = False
    sampled_out_rows = 0
    if max_rows is not None and len(retained_records) > max_rows:
        retained_records = _stratified_sample_records(retained_records, max_rows=max_rows, seed=seed)
        sampling_applied = True
        sampled_out_rows = rows_after_dedup_and_conflict - len(retained_records)

    class_dist = dict(sorted(Counter(rec["label"] for rec in retained_records).items()))
    binary_dist = {
        "BENIGN": sum(1 for rec in retained_records if rec["binary_label"] == 0),
        "ATTACK": sum(1 for rec in retained_records if rec["binary_label"] == 1),
    }

    summary: dict[str, Any] = {
        "files_read": [p.name for p in csv_files],
        "feature_columns": FEATURE_COLUMNS,
        "source_column_mapping": SOURCE_TO_CANONICAL,
        "unmappable_synthetic_features": UNMAPPABLE_SYNTHETIC_FEATURES,
        "notes": {
            "duration_unit": (
                "CIC-IDS2017 Flow Duration is recorded in microseconds, whereas "
                "SentinelAI synthetic nids_train_synthetic.csv uses second-scale durations."
            ),
        },
        "row_counts": {
            "total_rows_read": total_rows_read,
            "dropped_invalid_total": sum(drop_counts.values()),
            "dropped_by_reason": {
                "missing_label": drop_counts["missing_label"],
                "non_numeric": drop_counts["non_numeric"],
                "non_finite": drop_counts["non_finite"],
                "negative_flow_duration": drop_counts["negative_flow_duration"],
                "negative_packet_count": drop_counts["negative_packet_count"],
                "invalid_dst_port": drop_counts["invalid_dst_port"],
            },
            "valid_rows_before_dedup": valid_rows_before_dedup,
            "rows_after_dedup_and_conflict": rows_after_dedup_and_conflict,
            "rows_retained_final": len(retained_records),
        },
        "duplicates": {
            "deduplicate_exact": deduplicate_exact,
            "exact_duplicate_rows_detected_total": (
                exact_duplicates_non_conflicting + exact_duplicates_within_conflicts
            ),
            "exact_duplicate_rows_non_conflicting": exact_duplicates_non_conflicting,
            "exact_duplicate_rows_within_conflicts": exact_duplicates_within_conflicts,
            "exact_duplicate_rows_removed": exact_duplicate_rows_removed,
            "conflict_policy": conflict_policy,
            "conflicting_feature_vectors": len(conflict_records),
            "conflicting_rows_total": conflicting_rows_total,
            "quarantined_conflict_rows_before_dedup": quarantined_conflict_rows_before_dedup,
            "quarantined_conflict_label_pairs": quarantined_conflict_pairs_after_dedup,
            "conflict_examples": conflict_records[:max_conflict_examples],
        },
        "sampling": {
            "max_rows_requested": max_rows,
            "sampling_applied": sampling_applied,
            "seed": seed,
            "sampled_out_rows": sampled_out_rows,
        },
        "class_distribution": class_dist,
        "binary_distribution": binary_dist,
    }
    return retained_records, summary, conflict_records


def write_preprocessed_csv(records: Sequence[dict[str, Any]], output_csv: Path) -> None:
    """Write cleaned CIC-IDS2017 modeling records to CSV."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = FEATURE_COLUMNS + ["label", "binary_label"]
    with output_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            writer.writerow({key: rec[key] for key in fieldnames})


def load_preprocessed_csv(csv_path: Path) -> list[dict[str, Any]]:
    """Load preprocessed CSV produced by `write_preprocessed_csv`."""
    records: list[dict[str, Any]] = []
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        expected = set(FEATURE_COLUMNS + ["label", "binary_label"])
        if reader.fieldnames is None or not expected.issubset(set(reader.fieldnames)):
            raise ValueError(
                f"Preprocessed CSV {csv_path} missing expected columns {sorted(expected)}"
            )
        for row in reader:
            records.append(
                {
                    "flow_duration": float(row["flow_duration"]),
                    "total_fwd_packets": float(row["total_fwd_packets"]),
                    "total_bwd_packets": float(row["total_bwd_packets"]),
                    "dst_port": int(float(row["dst_port"])),
                    "label": row["label"],
                    "binary_label": int(row["binary_label"]),
                }
            )
    return records


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Preprocess CIC-IDS2017 MachineLearningCVE CSVs without silent conflict discard."
    )
    parser.add_argument(
        "--input",
        nargs="+",
        type=Path,
        required=True,
        help="One or more CIC-IDS2017 CSV files or directories containing CSV files.",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=DEFAULT_PROCESSED_CSV,
        help="Destination path for preprocessed CSV.",
    )
    parser.add_argument(
        "--summary-json",
        type=Path,
        default=DEFAULT_SUMMARY_JSON,
        help="Destination path for preprocessing summary JSON.",
    )
    parser.add_argument(
        "--conflicts-json",
        type=Path,
        default=DEFAULT_CONFLICTS_JSON,
        help="Destination path for full conflicting-label duplicate report JSON.",
    )
    parser.add_argument(
        "--no-deduplicate-exact",
        action="store_true",
        help="Keep exact (feature, label) duplicate rows instead of removing them.",
    )
    parser.add_argument(
        "--conflict-policy",
        choices=CONFLICT_POLICIES,
        default="quarantine",
        help=(
            "How to handle conflicting-label duplicates (same feature vector, different labels): "
            "'quarantine' (exclude from output and report explicitly), 'keep_all', or 'fail'."
        ),
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Optional stratified cap on retained rows after preprocessing.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed used for stratified --max-rows sampling.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    records, summary, conflicts = preprocess_cicids2017_files(
        args.input,
        deduplicate_exact=not args.no_deduplicate_exact,
        conflict_policy=args.conflict_policy,
        max_rows=args.max_rows,
        seed=args.seed,
    )
    write_preprocessed_csv(records, args.output_csv)
    args.summary_json.parent.mkdir(parents=True, exist_ok=True)
    args.summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    args.conflicts_json.parent.mkdir(parents=True, exist_ok=True)
    args.conflicts_json.write_text(
        json.dumps(
            {
                "conflict_policy": args.conflict_policy,
                "conflicting_feature_vectors": len(conflicts),
                "conflicts": conflicts,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Preprocessed rows written to: {args.output_csv} ({len(records)} rows)")
    print(f"Summary saved to: {args.summary_json}")
    print(f"Conflicts report saved to: {args.conflicts_json} ({len(conflicts)} vectors)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
