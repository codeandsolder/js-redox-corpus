"""Current scanner/grade contracts and exact-content migration evidence."""
from __future__ import annotations

import codecs
import hashlib
import sqlite3
from pathlib import Path

SEMANTIC_CONTRACT = "js-sus-scan/v11"
PREVIOUS_SEMANTIC_CONTRACT = "js-sus-scan/v10"
ANALYSIS_CONTRACT = "safe-deob+sus/v8"
PREVIOUS_ANALYSIS_CONTRACT = "safe-deob+sus/v7"

# v11 only reclassifies existing v10 mba_helper candidates; discovery
# eligibility and raw weights are unchanged. Complete v10 evidence with no
# such candidate is unaffected, provided the exact scanned bytes still exist.
UNAFFECTED_SCANNER_ROW = """json_valid(raw_signal_kinds_json)
    AND json_valid(actionable_signal_kinds_json)
    AND CASE WHEN json_valid(raw_signal_kinds_json)
        THEN json_type(raw_signal_kinds_json) = 'object'
         AND json_type(raw_signal_kinds_json, '$.mba_helper') IS NULL
        ELSE 0 END
    AND CASE WHEN json_valid(actionable_signal_kinds_json)
        THEN json_type(actionable_signal_kinds_json) = 'object'
         AND json_type(actionable_signal_kinds_json, '$.mba_helper') IS NULL
        ELSE 0 END
    AND parse_recovery IS NULL"""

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
