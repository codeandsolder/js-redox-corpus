"""Current scanner/grade contracts and exact-content migration evidence."""
from __future__ import annotations

import codecs
import hashlib
import json
import sqlite3
from pathlib import Path

SEMANTIC_CONTRACT = "js-sus-scan/v11"
PREVIOUS_SEMANTIC_CONTRACT = "js-sus-scan/v10"
ANALYSIS_CONTRACT = "safe-deob+sus/v8"
PREVIOUS_ANALYSIS_CONTRACT = "safe-deob+sus/v7"

# v11 only reclassifies existing v10 mba_helper candidates; discovery
# eligibility and raw weights are unchanged. Complete v10 evidence with no
# such candidate is unaffected, provided the exact scanned bytes still exist.
UNAFFECTED_SCANNER_ROW = """unaffected_numeric_helper_inventory(
        raw_signal_kinds_json, raw_signal_count,
        actionable_signal_kinds_json, actionable_signal_count
    )=1 AND parse_recovery IS NULL"""


def _signal_inventory(encoded: str, expected_count: int) -> dict[str, int]:
    def unique_pairs(pairs: list[tuple[str, int]]) -> dict[str, int]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate signal kind")
        return result

    counts = json.loads(encoded, object_pairs_hook=unique_pairs)
    if not isinstance(counts, dict) or any(
        type(count) is not int or count <= 0 for count in counts.values()
    ) or sum(counts.values()) != expected_count:
        raise ValueError("inconsistent signal inventory")
    return counts


def unaffected_numeric_helper_inventory(
    raw: str, raw_count: int, actionable: str, actionable_count: int
) -> int:
    """Only inherit complete, internally consistent candidate inventories."""
    try:
        raw_kinds = _signal_inventory(raw, raw_count)
        actionable_kinds = _signal_inventory(actionable, actionable_count)
    except (ValueError, TypeError):
        return 0
    return int(
        "mba_helper" not in raw_kinds
        and "mba_helper" not in actionable_kinds
        and all(raw_kinds.get(kind, 0) >= count for kind, count in actionable_kinds.items())
    )


MIGRATION_CHUNK_BYTES = 64 * 1024


def scanner_input_unchanged(path: str | None, expected_sha256: str | None) -> int:
    """Verify exact retained UTF-8 bytes for inherited scanner evidence."""
    if not path or not expected_sha256:
        return 0
    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    try:
        with Path(path).open("rb") as source:
            while chunk := source.read(MIGRATION_CHUNK_BYTES):
                digest.update(chunk)
                decoder.decode(chunk)
        decoder.decode(b"", final=True)
    except (OSError, UnicodeError):
        return 0
    return int(digest.hexdigest() == expected_sha256)


def register_scanner_migration_proof(db: sqlite3.Connection) -> None:
    db.create_function("scanner_input_unchanged", 2, scanner_input_unchanged)
    db.create_function("unaffected_numeric_helper_inventory", 4, unaffected_numeric_helper_inventory, deterministic=True)
