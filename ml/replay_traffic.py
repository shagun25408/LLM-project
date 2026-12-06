"""Safely replay a small UNSW-NB15 CSV sample into CyberGuard AI.

This is a local training/demo simulator. It only sends pre-recorded dataset
rows to the defensive API and never captures traffic, scans systems, or makes
network changes.
"""

import argparse
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CSV = PROJECT_ROOT / "data" / "raw" / "UNSW_NB15_testing-set.csv"
LABEL_COLUMNS = {"id", "attack_cat", "label"}


def send_event(api_url: str, ingest_key: str, payload: dict) -> dict:
    request = urllib.request.Request(
        f"{api_url.rstrip('/')}/api/v1/events/network-flow",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Ingest-Key": ingest_key},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay a safe UNSW-NB15 dataset sample.")
    parser.add_argument("--file", type=Path, default=DEFAULT_CSV, help="UNSW-NB15-compatible CSV path")
    parser.add_argument("--api-url", default="http://localhost:8000", help="CyberGuard API base URL")
    parser.add_argument("--ingest-key", required=True, help="INGEST_API_KEY value; do not commit it")
    parser.add_argument("--rows", type=int, default=25, help="Maximum dataset rows to replay")
    parser.add_argument("--interval", type=float, default=0.5, help="Seconds between events")
    parser.add_argument("--source-ip", default="198.51.100.50", help="Display label for replayed source")
    parser.add_argument("--destination-ip", default="203.0.113.20", help="Display label for replayed destination")
    parser.add_argument("--target-service", default="Network Gateway", help="Display label for target service")
    args = parser.parse_args()

    if args.rows < 1 or args.rows > 500:
        parser.error("--rows must be between 1 and 500")
    if args.interval < 0:
        parser.error("--interval cannot be negative")
    if not args.file.exists():
        parser.error(f"Dataset not found: {args.file}")

    traffic_data = pd.read_csv(args.file, nrows=args.rows)
    feature_columns = [column for column in traffic_data.columns if column not in LABEL_COLUMNS]
    print(f"Replaying {len(traffic_data)} safe dataset rows to {args.api_url}...")

    attacks = 0
    for row_number, (_, row) in enumerate(traffic_data.iterrows(), start=1):
        # Pandas' JSON exporter converts NumPy values into JSON-safe Python values.
        features = json.loads(row[feature_columns].to_json())
        payload = {
            "features": features,
            "source_ip": args.source_ip,
            "destination_ip": args.destination_ip,
            "target_service": args.target_service,
            "metadata": {"simulator": "UNSW-NB15 replay", "row_number": row_number},
        }
        try:
            result = send_event(args.api_url, args.ingest_key, payload)
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")
            raise SystemExit(f"API rejected row {row_number}: HTTP {error.code} {detail}")
        except urllib.error.URLError as error:
            raise SystemExit(f"Could not reach the API: {error.reason}")

        if result["classification"] == "ATTACK":
            attacks += 1
        print(f"Row {row_number:03d}: {result['classification']} ({result['attack_probability']:.1%})")
        if args.interval:
            time.sleep(args.interval)

    print(f"Replay complete: {len(traffic_data)} flows sent, {attacks} attacks classified.")


if __name__ == "__main__":
    main()
