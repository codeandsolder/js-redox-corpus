#!/usr/bin/env python3
"""Exercise reporting semantics against independent competing grade histories."""
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("report-corpus-pipeline.py")

def main():
    with tempfile.TemporaryDirectory(prefix="js-redox-pipeline-report-test-") as work:
        root = Path(work)
        database = root / "catalog.sqlite"
        manifest = root / "manifest.tsv"
        frontier = root / "frontier"
        names = ["zero", "weak", "clustered", "preserved", "partial", "invalid", "missing", "transport", "nuisance"]
        digests = {name: hashlib.sha256(name.encode()).hexdigest() for name in names}
        with sqlite3.connect(database) as db:
            db.executescript("""
                CREATE TABLE current_body(sha256 TEXT PRIMARY KEY,representative_path TEXT,bytes INTEGER);
                CREATE TABLE body_scan(sha256 TEXT PRIMARY KEY,content_kind TEXT,nuisance TEXT);
                CREATE TABLE body_representation_edge(transport_sha256 TEXT,evidence TEXT);
                CREATE TABLE body_analysis_run(
                    sha256 TEXT,analysis_contract TEXT,pipeline_id TEXT,deob_status TEXT,
                    deob_refusal_reason TEXT,deob_analysis_complete INTEGER,analysis_complete INTEGER,
                    fatal_error INTEGER,actionable_top_score INTEGER,actionable_signal_count INTEGER,
                    deob_completion TEXT,transform_total INTEGER,
                    PRIMARY KEY(sha256,analysis_contract,pipeline_id));
            """)
            for name in names:
                db.execute("INSERT INTO current_body VALUES(?,?,?)",(digests[name],f"/{name}.js",10))
                db.execute("INSERT INTO body_scan VALUES(?,?,?)",(digests[name],"javascript","noise" if name=="nuisance" else None))
            db.execute("INSERT INTO body_representation_edge VALUES(?,?)",(digests["transport"],"exact:utf8"))
            def grade(name,pipeline="new",contract="current",status="ok",complete=1,scan=1,fatal=0,score=0,signals=0,completion="fixed_point",reason=None):
                db.execute("INSERT INTO body_analysis_run VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(
                    digests[name],contract,pipeline,status,reason,complete,scan,fatal,score,signals,completion,4))
            grade("zero")
            grade("weak",signals=2)
            grade("clustered",score=17,signals=3)
            grade("preserved",status="preserved",complete=0,scan=0,completion="preserved",reason="legacy")
            grade("partial",complete=0,score=9,signals=2,completion="iteration_limit")
            grade("invalid",status="refused",complete=None,fatal=1,completion=None,reason="parse")
            grade("missing",pipeline="other")
            grade("transport")
            grade("nuisance")
            for name in names[:7]:
                grade(name,pipeline="old",contract="previous",score=17,signals=3)
            # A different pipeline must not improve the fresh frontier.
            grade("clustered",pipeline="inherited:better")
        manifest.write_text("".join(f"{digests[name]}\t10\t/{name}.js\n" for name in names[:7]))
        args=[sys.executable,str(SCRIPT),"--database",str(database),"--analysis-contract","current","--pipeline-id","new","--baseline-contract","previous","--baseline-pipeline","old"]
        result=json.loads(subprocess.check_output([*args,"--manifest",str(manifest),"--frontier-dir",str(frontier)],text=True))
        assert result["population"]==7 and result["recorded"]==6 and result["unrecorded"]==1,result
        assert result["qualified"]==3 and result["qualified_zero"]==1,result
        assert result["detector_all"]=={"zero":2,"weak":1,"clustered":2,"fatal":1},result
        assert result["detector_qualified"]=={"zero":1,"weak":1,"clustered":1},result
        assert result["baseline"]["clustered_transition"]=={"zero":1,"weak":1,"clustered":1,"preserved":1,"incomplete":1,"fatal":1,"unrecorded":1},result
        assert result["frontier"]=={"missing":1,"invalid":1,"unqualified":2,"clustered-qualified":1,"weak-qualified":1,"zero-qualified":1},result
        assert (frontier/"clustered-qualified.txt").read_text()=="/clustered.js\n"
        assert set((frontier/"unqualified.txt").read_text().splitlines())=={"/preserved.js","/partial.js"}
        canonical=json.loads(subprocess.check_output(args,text=True))
        assert canonical["population"]==7 and canonical["qualified_zero"]==1,canonical
        assert canonical["manifest_sha256"] is None
        print("PASS: exact pipeline coverage excludes inherited/other runs and unqualified zero detector results")
if __name__=="__main__":
    main()
