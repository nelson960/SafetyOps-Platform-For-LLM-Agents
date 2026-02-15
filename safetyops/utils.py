from __future__ import annotations

import json
import secrets
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True))
            f.write("\n")


def short_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(6)}"


def hash_obj(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{sha256(canonical).hexdigest()}"


def stable_number(key: str, low: int, high: int) -> int:
    if low > high:
        raise ValueError("low must be <= high")
    digest = sha256(key.encode("utf-8")).hexdigest()
    span = (high - low) + 1
    return low + (int(digest[:8], 16) % span)

