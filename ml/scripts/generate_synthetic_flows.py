"""Generate a deterministic synthetic network-flow dataset for offline M3 ML training."""

import csv
from pathlib import Path

import numpy as np

ROOT_DIR = Path(__file__).resolve().parents[2]
OUTPUT_CSV = ROOT_DIR / "data" / "synthetic" / "nids_train_synthetic.csv"

BENIGN_PORTS = [80, 443, 53, 22, 123, 8080]
SUSPICIOUS_PORTS = [22, 23, 445, 3389, 4444, 8443, 31337]


def generate_dataset(output_path: Path = OUTPUT_CSV, seed: int = 42) -> Path:
    rng = np.random.default_rng(seed)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, float | int]] = []

    # 4,000 synthetic benign flows
    for _ in range(4000):
        rows.append(
            {
                "flow_duration": round(float(rng.uniform(10.0, 2500.0)), 2),
                "total_fwd_packets": int(rng.integers(1, 35)),
                "total_bwd_packets": int(rng.integers(1, 35)),
                "dst_port": int(rng.choice(BENIGN_PORTS)),
                "src_port": int(rng.integers(1024, 65535)),
                "is_suspicious": 0,
            }
        )

    # 2,000 synthetic suspicious flows (high packet bursts, asymmetric responses, short bursts)
    for _ in range(2000):
        rows.append(
            {
                "flow_duration": round(float(rng.uniform(1.0, 120.0)), 2),
                "total_fwd_packets": int(rng.integers(120, 2000)),
                "total_bwd_packets": int(rng.integers(0, 6)),
                "dst_port": int(rng.choice(SUSPICIOUS_PORTS)),
                "src_port": int(rng.integers(1024, 65535)),
                "is_suspicious": 1,
            }
        )

    rng.shuffle(rows)

    fieldnames = [
        "flow_duration",
        "total_fwd_packets",
        "total_bwd_packets",
        "dst_port",
        "src_port",
        "is_suspicious",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    return output_path


if __name__ == "__main__":
    out = generate_dataset()
    print(f"Generated synthetic training dataset at: {out}")
