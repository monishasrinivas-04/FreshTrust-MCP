
"""Persist benchmark measurements as JSON Lines records."""

import json
import math
import time
from pathlib import Path
from collections.abc import Mapping


def _json_safe(value):
    """Convert values into JSON-safe representations."""
    if isinstance(value, Mapping):
        return {
            str(key): _json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]

    if isinstance(value, float) and not math.isfinite(value):
        return None

    if isinstance(value, (str, int, float, bool)) or value is None:
        return value

    return str(value)


def save_measurement(record, path="data/evaluation_results.jsonl"):
    """
    Append one benchmark measurement to a JSONL file.

    Existing record fields and the default output path are preserved.
    """
    if not isinstance(record, Mapping):
        raise TypeError("Benchmark record must be a mapping.")

    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    safe_record = _json_safe(record)

    # Preserve caller-provided timestamps. Add one only when absent.
    safe_record.setdefault("recorded_at", time.time())

    with output_path.open("a", encoding="utf-8", newline="\n") as file:
        file.write(
            json.dumps(
                safe_record,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        )
