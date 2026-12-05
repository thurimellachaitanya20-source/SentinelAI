export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB
export const ALLOWED_UPLOAD_EXTENSIONS = [".csv", ".jsonl", ".ndjson"] as const;

export interface UploadValidationResult {
  valid: boolean;
  error: string | null;
}

export function validateUploadFile(file: { name: string; size: number } | null): UploadValidationResult {
  if (!file) {
    return { valid: false, error: "Please select a .csv, .jsonl, or .ndjson file." };
  }

  const lowerName = file.name.trim().toLowerCase();
  const hasAllowedExt = ALLOWED_UPLOAD_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  if (!hasAllowedExt) {
    return {
      valid: false,
      error: "Unsupported file extension. Allowed formats: .csv, .jsonl, .ndjson.",
    };
  }

  if (file.size === 0) {
    return { valid: false, error: "Selected file is empty (0 bytes)." };
  }

  if (file.size > MAX_UPLOAD_BYTES) {
    return {
      valid: false,
      error: "Selected file exceeds the 10 MB maximum upload size.",
    };
  }

  return { valid: true, error: null };
}
