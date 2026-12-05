import type { AlertDisposition } from "../types/api";

export const MAX_ALERT_RATIONALE_LENGTH = 2000;

export const ALERT_DISPOSITION_LABELS: Record<AlertDisposition, string> = {
  needs_review: "Needs Review",
  true_positive: "True Positive",
  false_positive: "False Positive",
};

export interface AlertReviewValidationResult {
  valid: boolean;
  cleanedRationale: string | null;
  error: string | null;
}

export function validateAlertReview(
  disposition: AlertDisposition,
  rationale: string
): AlertReviewValidationResult {
  if (rationale.length > MAX_ALERT_RATIONALE_LENGTH) {
    return {
      valid: false,
      cleanedRationale: null,
      error: `Analyst rationale must not exceed ${MAX_ALERT_RATIONALE_LENGTH} characters.`,
    };
  }

  const trimmed = rationale.trim();
  const cleanedRationale = trimmed.length > 0 ? trimmed : null;

  if ((disposition === "true_positive" || disposition === "false_positive") && !cleanedRationale) {
    return {
      valid: false,
      cleanedRationale: null,
      error: `Analyst rationale is required when marking an alert as ${ALERT_DISPOSITION_LABELS[disposition]}.`,
    };
  }

  return { valid: true, cleanedRationale, error: null };
}
