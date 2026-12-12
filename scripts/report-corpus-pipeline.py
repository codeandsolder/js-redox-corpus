#!/usr/bin/env python3
"""Measure a single fresh corpus pipeline against an exact canonical population."""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

from analysis_contract import ANALYSIS_CONTRACT
from corpus_env import CORPUS_ROOT

QUALIFIED = """deob_status='ok' AND deob_analysis_complete=1
               AND analysis_complete=1 AND fatal_error=0"""
DETECTOR = """CASE WHEN f.fatal_error!=0 THEN 'fatal'
                   WHEN f.actionable_top_score>0 THEN 'clustered'
                   WHEN f.actionable_signal_count>0 THEN 'weak'
                   ELSE 'zero' END"""
CANONICAL = """SELECT c.sha256,c.representative_path,c.bytes
 FROM current_body c JOIN body_scan s USING(sha256)
 WHERE s.content_kind >= 'javascript' AND s.content_kind < 'javascripu'
   AND s.nuisance IS NULL
   AND NOT EXISTS (SELECT 1 FROM body_representation_edge e
      WHERE e.transport_sha256=c.sha256 AND e.evidence LIKE 'exact:%')"""


def manifest_rows(path: Path):
    with path.open(encoding="utf-8") as source:
        for index, line in enumerate(source, 1):
            digest, size, name = line.rstrip("\n").split("\t", 2)
            if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                raise ValueError(f"invalid manifest digest at line {index}")
            size = int(size)
            if size < 0 or not name:
                raise ValueError(f"invalid manifest body at line {index}")
            yield digest, name, size


def materialize_population(db: sqlite3.Connection, manifest: Path | None):
    db.execute("""CREATE TEMP TABLE population(
        sha256 TEXT PRIMARY KEY, path TEXT NOT NULL, bytes INTEGER NOT NULL
    ) WITHOUT ROWID""")
    if manifest is None:
        db.execute(f"INSERT INTO population {CANONICAL}")
        return None
    db.executemany("INSERT INTO population VALUES(?,?,?)", manifest_rows(manifest))
    with manifest.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def groups(db, query, parameters=()):
    return {key: count for key, count in db.execute(query, parameters)}


def measure(db, contract, pipeline, manifest=None, baseline=None):
    if pipeline.startswith("inherited:"):
        raise ValueError("coverage requires a fresh, not inherited, pipeline")
    manifest_sha = materialize_population(db, manifest)
    db.execute("""CREATE TEMP TABLE fresh AS
        SELECT a.sha256,a.deob_status,a.deob_refusal_reason,a.deob_analysis_complete,
            a.analysis_complete,a.fatal_error,a.actionable_top_score,
            a.actionable_signal_count,a.deob_completion,a.transform_total
        FROM body_analysis_run a JOIN population p USING(sha256)
        WHERE a.analysis_contract=? AND a.pipeline_id=?""", (contract, pipeline))
    db.execute("CREATE UNIQUE INDEX fresh_sha ON fresh(sha256)")
    population, source_bytes = db.execute(
        "SELECT count(*),coalesce(sum(bytes),0) FROM population").fetchone()
    recorded = db.execute("SELECT count(*) FROM fresh").fetchone()[0]
    qualified = groups(db, f"SELECT {DETECTOR},count(*) FROM fresh f WHERE {QUALIFIED} GROUP BY 1")
    result = {
        "schema": "js-redox-exact-pipeline-coverage/v1",
        "analysis_contract": contract,
        "pipeline_id": pipeline,
        "manifest_sha256": manifest_sha,
        "population": population,
        "source_bytes": source_bytes,
        "recorded": recorded,
        "unrecorded": population - recorded,
        "status": groups(db, "SELECT deob_status,count(*) FROM fresh GROUP BY 1"),
        "completion": groups(db, "SELECT coalesce(deob_completion,'unknown'),count(*) FROM fresh GROUP BY 1"),
        "unqualified_reasons": groups(db, """SELECT deob_status||':'||deob_refusal_reason,count(*)
            FROM fresh WHERE deob_refusal_reason IS NOT NULL GROUP BY 1"""),
        "detector_all": groups(db, f"SELECT {DETECTOR},count(*) FROM fresh f GROUP BY 1"),
        "detector_qualified": qualified,
        "qualified": sum(qualified.values()),
        "qualified_zero": qualified.get("zero", 0),
        "qualified_zero_fraction": qualified.get("zero", 0) / population if population else None,
        "transform_total": db.execute("SELECT coalesce(sum(transform_total),0) FROM fresh").fetchone()[0],
    }
    if baseline:
        old_contract, old_pipeline = baseline
        result["baseline"] = {
            "analysis_contract": old_contract,
            "pipeline_id": old_pipeline,
            "clustered_transition": groups(db, f"""SELECT CASE
                WHEN f.sha256 IS NULL THEN 'unrecorded'
                WHEN f.fatal_error!=0 THEN 'fatal'
                WHEN f.deob_status!='ok' THEN f.deob_status
                WHEN coalesce(f.deob_analysis_complete,0)!=1 OR f.analysis_complete!=1 THEN 'incomplete'
                ELSE {DETECTOR}
                END,count(*)
                FROM body_analysis_run old JOIN population p USING(sha256)
                LEFT JOIN fresh f USING(sha256)
                WHERE old.analysis_contract=? AND old.pipeline_id=?
                  AND old.actionable_top_score>0 AND old.fatal_error=0 GROUP BY 1""",
                (old_contract, old_pipeline)),
        }
    return result


def emit_frontier(db, directory):
    directory.mkdir(parents=True, exist_ok=True)
    filters = {
        "missing": "f.sha256 IS NULL",
        "invalid": "f.fatal_error!=0",
        "unqualified": f"f.sha256 IS NOT NULL AND f.fatal_error=0 AND NOT coalesce(({QUALIFIED}),0)",
        "clustered-qualified": f"({QUALIFIED}) AND f.actionable_top_score>0",
        "weak-qualified": f"({QUALIFIED}) AND f.actionable_top_score=0 AND f.actionable_signal_count>0",
        "zero-qualified": f"({QUALIFIED}) AND f.actionable_top_score=0 AND f.actionable_signal_count=0",
    }
    counts = {}
    for name, condition in filters.items():
        rows = db.execute(f"""SELECT p.path FROM population p LEFT JOIN fresh f USING(sha256)
            WHERE {condition} ORDER BY f.actionable_top_score DESC,p.bytes,p.sha256""")
        count = 0
        with (directory / f"{name}.txt").open("w", encoding="utf-8") as target:
            for (path,) in rows:
                target.write(path + "\n")
                count += 1
        counts[name] = count
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=CORPUS_ROOT/"preclass/corpus.sqlite")
    parser.add_argument("--manifest", type=Path, help="Pinned SHA-256, byte count, path TSV")
    parser.add_argument("--analysis-contract", default=ANALYSIS_CONTRACT)
    parser.add_argument("--pipeline-id", required=True)
    parser.add_argument("--baseline-contract")
    parser.add_argument("--baseline-pipeline")
    parser.add_argument("--frontier-dir", type=Path)
    args = parser.parse_args()
    if bool(args.baseline_contract) != bool(args.baseline_pipeline):
        parser.error("baseline contract and pipeline must be supplied together")
    baseline = (args.baseline_contract, args.baseline_pipeline) if args.baseline_contract else None
    with sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True) as db:
        result = measure(db, args.analysis_contract, args.pipeline_id, args.manifest, baseline)
        if args.frontier_dir:
            result["frontier"] = emit_frontier(db, args.frontier_dir)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
