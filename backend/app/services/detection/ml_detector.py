import json
import logging
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

from app.config import settings
from app.db.models import NormalizedEvent
from app.schemas.detection import AlertSeverity, DetectorType
from app.services.detection.auth_rules import AlertCandidate

logger = logging.getLogger(__name__)

MODEL_NAME = "rf_nids_v1"
REQUIRED_ML_FEATURES = ("flow_duration", "total_fwd_packets", "total_bwd_packets")
FEATURE_ORDER = (
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "dst_port",
    "src_port",
)
TRAINING_DATA_ORIGIN = "synthetic_only"
DURATION_UNIT = "seconds"
TARGET_COLUMN = "is_suspicious"
MAX_MODEL_ARTIFACT_BYTES = 50 * 1024 * 1024  # 50 MB upper bound for approved artifact

BACKEND_DIR = Path(__file__).resolve().parents[3]
REPO_ROOT = BACKEND_DIR.parent
APPROVED_ARTIFACTS_DIR = (REPO_ROOT / "ml" / "artifacts").resolve()
APPROVED_MODEL_FILENAME = "nids_rf_v1.joblib"


@dataclass
class MLDetectResult:
    """Output of evaluating network-flow events with the offline Random Forest artifact."""

    alerts: list[AlertCandidate] = field(default_factory=list)
    skipped_events: int = 0
    ml_status: str = "loaded"
    warnings: list[str] = field(default_factory=list)


class NidsMLDetector:
    """Lazy loader and inference wrapper for the offline NIDS Random Forest model."""

    def __init__(
        self,
        model_path: str | Path | None = None,
        threshold: float | None = None,
        *,
        allowed_dir: Path | None = None,
    ) -> None:
        raw_path = Path(model_path or settings.ml_model_path)
        if not raw_path.is_absolute():
            # Resolve relative to backend/ directory
            raw_path = BACKEND_DIR / raw_path
        self.raw_model_path = raw_path
        self.model_path = raw_path.resolve()
        self.allowed_dir = (allowed_dir or APPROVED_ARTIFACTS_DIR).resolve()
        self._enforce_approved_filename = allowed_dir is None
        self.threshold = settings.ml_confidence_threshold if threshold is None else threshold
        self._model = None
        self._load_error: str | None = None
        self._schema_verified: bool = False

    def _is_approved_model_path(self) -> bool:
        """Restrict runtime model loading to the approved artifact directory and filename."""
        try:
            self.model_path.relative_to(self.allowed_dir)
        except ValueError:
            logger.warning("Rejected ML model path outside approved artifacts directory.")
            self._load_error = "ML model artifact is unavailable."
            return False

        if self._enforce_approved_filename and self.model_path.name != APPROVED_MODEL_FILENAME:
            logger.warning("Rejected unapproved ML model artifact filename: %s", self.model_path.name)
            self._load_error = "ML model artifact is unavailable."
            return False

        if self.model_path.suffix.lower() != ".joblib":
            self._load_error = "ML model artifact is unavailable."
            return False

        return True

    def _validate_sibling_metadata(self) -> bool:
        """Validate co-located feature_schema.json and optional metrics.json before loading."""
        schema_path = self.model_path.parent / "feature_schema.json"
        if not schema_path.is_file():
            logger.warning("Missing feature_schema.json alongside ML model artifact.")
            self._load_error = "ML feature schema definition is missing."
            return False
        try:
            payload = json.loads(schema_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Failed to parse feature_schema.json: %s", exc)
            self._load_error = "ML feature schema definition is invalid."
            return False

        if not isinstance(payload, dict):
            self._load_error = "ML feature schema definition is invalid."
            return False
        if payload.get("model_name") != MODEL_NAME:
            self._load_error = "ML model artifact metadata mismatch."
            return False
        if payload.get("target") != TARGET_COLUMN:
            self._load_error = "ML model artifact target mismatch."
            return False
        expected = payload.get("features")
        if expected != list(FEATURE_ORDER):
            logger.warning("ML feature schema mismatch in feature_schema.json: %s", expected)
            self._load_error = "ML model artifact schema mismatch; synthetic and experimental models are isolated."
            return False

        metrics_path = self.model_path.parent / "metrics.json"
        if metrics_path.is_file():
            try:
                metrics_payload = json.loads(metrics_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Failed to parse metrics.json: %s", exc)
                self._load_error = "ML model metadata definition is invalid."
                return False
            if (
                not isinstance(metrics_payload, dict)
                or metrics_payload.get("model_name") != MODEL_NAME
                or metrics_payload.get("dataset_type") != TRAINING_DATA_ORIGIN
                or metrics_payload.get("algorithm") != "RandomForestClassifier"
            ):
                self._load_error = "ML model artifact metadata mismatch."
                return False

        return True

    def _ensure_loaded(self) -> bool:
        if self._model is not None:
            return True
        if not self._is_approved_model_path():
            self._model = None
            self._schema_verified = False
            return False
        if not self.model_path.is_file():
            logger.warning("ML model artifact not found.")
            self._load_error = "ML model artifact is unavailable."
            self._schema_verified = False
            return False
        file_size = self.model_path.stat().st_size
        if file_size <= 0 or file_size > MAX_MODEL_ARTIFACT_BYTES:
            logger.warning("ML model artifact size out of bounds: %d", file_size)
            self._load_error = "ML model artifact is invalid."
            self._schema_verified = False
            return False
        if not self._validate_sibling_metadata():
            self._model = None
            self._schema_verified = False
            return False
        try:
            loaded = joblib.load(self.model_path)
            if not isinstance(loaded, RandomForestClassifier):
                self._load_error = "ML model artifact has unexpected estimator type."
                self._model = None
                self._schema_verified = False
                return False
            if not hasattr(loaded, "predict_proba"):
                self._load_error = "ML model artifact does not support probability predictions."
                self._model = None
                self._schema_verified = False
                return False
            n_features = getattr(loaded, "n_features_in_", None)
            if n_features is None or int(n_features) != len(FEATURE_ORDER):
                logger.warning(
                    "ML model feature count mismatch: expected %d, got %s",
                    len(FEATURE_ORDER),
                    n_features,
                )
                self._load_error = (
                    f"ML model artifact schema mismatch (expected {len(FEATURE_ORDER)} features, "
                    f"got {n_features}); synthetic and experimental models are isolated."
                )
                self._model = None
                self._schema_verified = False
                return False
            classes = getattr(loaded, "classes_", None)
            if classes is None or len(classes) < 2:
                self._load_error = "ML model artifact has fewer than 2 target classes."
                self._model = None
                self._schema_verified = False
                return False
            self._model = loaded
            self._load_error = None
            self._schema_verified = True
            return True
        except Exception as exc:
            logger.warning("Failed to load ML model artifact: %s", exc)
            self._load_error = "ML model artifact failed to load."
            self._model = None
            self._schema_verified = False
            return False

    def get_model_metadata(self) -> dict[str, Any]:
        """Return safe, non-secret metadata describing the active synthetic runtime ML model."""
        loaded = self._ensure_loaded()
        return {
            "model_name": MODEL_NAME,
            "status": "loaded" if loaded else "unavailable",
            "training_data_origin": TRAINING_DATA_ORIGIN,
            "duration_unit": DURATION_UNIT,
            "expected_features": list(FEATURE_ORDER),
            "feature_count": len(FEATURE_ORDER),
            "confidence_threshold": self.threshold,
            "schema_verified": self._schema_verified,
            "experimental_cicids2017_integrated": False,
            "warning": self._load_error,
            "note": (
                "Runtime NIDS ML uses synthetic rf_nids_v1 (5 features, seconds-scale duration). "
                "Experimental CIC-IDS2017 models (4 features, microsecond duration) remain isolated."
            ),
        }

    @staticmethod
    def _extract_feature_vector(event: NormalizedEvent) -> list[float] | None:
        if not isinstance(event.ml_features, dict):
            return None
        if (
            event.dst_port is None
            or event.src_port is None
            or isinstance(event.dst_port, bool)
            or isinstance(event.src_port, bool)
        ):
            return None
        if not (0 <= int(event.dst_port) <= 65535 and 0 <= int(event.src_port) <= 65535):
            return None

        values: list[float] = []
        for key in REQUIRED_ML_FEATURES:
            raw_val = event.ml_features.get(key)
            if raw_val is None or isinstance(raw_val, bool):
                return None
            try:
                num = float(raw_val)
            except (TypeError, ValueError):
                return None
            if not math.isfinite(num) or num < 0.0:
                return None
            values.append(num)

        values.append(float(event.dst_port))
        values.append(float(event.src_port))
        return values

    def evaluate(self, events: list[NormalizedEvent]) -> MLDetectResult:
        result = MLDetectResult()
        if not events:
            if not self._ensure_loaded():
                result.ml_status = "unavailable"
                if self._load_error:
                    result.warnings.append(self._load_error)
            return result

        if not self._ensure_loaded():
            result.ml_status = "unavailable"
            result.skipped_events = len(events)
            if self._load_error:
                result.warnings.append(self._load_error)
            return result

        valid_events: list[NormalizedEvent] = []
        vectors: list[list[float]] = []

        for ev in events:
            vec = self._extract_feature_vector(ev)
            if vec is None:
                result.skipped_events += 1
                continue
            valid_events.append(ev)
            vectors.append(vec)

        if not valid_events:
            return result

        X = np.array(vectors, dtype=np.float64)
        probas = self._model.predict_proba(X)[:, 1]

        for ev, prob, vec in zip(valid_events, probas, vectors):
            prob_float = float(prob)
            if prob_float >= self.threshold:
                severity = AlertSeverity.HIGH if prob_float >= 0.85 else AlertSeverity.MEDIUM
                result.alerts.append(
                    AlertCandidate(
                        dedup_key=f"ml_nids:{MODEL_NAME}:{ev.id}",
                        batch_id=ev.batch_id,
                        event_id=ev.id,
                        detector_type=DetectorType.ML_NIDS,
                        detector_name=MODEL_NAME,
                        title=f"Suspicious network flow detected ({ev.src_ip or 'unknown'} -> {ev.dst_ip or 'unknown'}:{ev.dst_port})",
                        description=(
                            f"Offline Random Forest model ({MODEL_NAME}) flagged flow "
                            f"with probability {prob_float:.4f}."
                        ),
                        severity=severity,
                        confidence=round(prob_float, 4),
                        evidence={
                            "model_name": MODEL_NAME,
                            "probability": round(prob_float, 4),
                            "features": dict(zip(FEATURE_ORDER, vec)),
                            "event_ids": [str(ev.id)],
                        },
                    )
                )

        return result
