"""Current scanner/grade contracts and exact-content migration evidence."""
from __future__ import annotations

import codecs
import hashlib
import sqlite3
from pathlib import Path

SEMANTIC_CONTRACT = "js-sus-scan/v10"
PREVIOUS_SEMANTIC_CONTRACT = "js-sus-scan/v9"
ANALYSIS_CONTRACT = "safe-deob+sus/v7"
PREVIOUS_ANALYSIS_CONTRACT = "safe-deob+sus/v6"

# A v9 selector signal can change even if an inconsistent historical row
# claims to describe a source without an equality comparison. Also require
# the absence of parser recovery when inheriting exact-source evidence.
UNAFFECTED_SCANNER_ROW = """raw_signal_kinds_json NOT LIKE '%"selector_dispatcher"%'
    AND parse_recovery IS NULL"""

SELECTOR_MIGRATION_CHUNK_BYTES = 64 * 1024


def selector_scan_unchanged(path: str | None, expected_sha256: str | None) -> int:
    """Prove that the exact scanned UTF-8 bytes contain no equality operator.

    Both selector detectors require a BinaryExpression with an equality
    operator; these tokens cannot be encoded with identifier escapes in JS.
    Searching literal bytes is only a necessary-condition exclusion, not a
    parser or obfuscation classifier. UTF-8 validation avoids incorrectly
    inheriting a source whose actual decoded text uses another encoding.
    """
    if not path or not expected_sha256:
        return 0
    digest = hashlib.sha256()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
    previous = b""
    try:
        with Path(path).open("rb") as source:
            while chunk := source.read(SELECTOR_MIGRATION_CHUNK_BYTES):
                boundary = previous + chunk
                if b"==" in boundary or b"!=" in boundary:
                    return 0
                digest.update(chunk)
                decoder.decode(chunk)
                previous = chunk[-1:]
        decoder.decode(b"", final=True)
    except (OSError, UnicodeError):
        return 0
    return int(digest.hexdigest() == expected_sha256)


def register_selector_migration_proof(db: sqlite3.Connection) -> None:
    db.create_function("selector_scan_unchanged", 2, selector_scan_unchanged)
