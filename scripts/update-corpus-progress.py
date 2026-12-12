#!/usr/bin/env python3
"""Run safe deobfuscation + semantic suspiciousness scan and persist per-body progress."""
from __future__ import annotations
import argparse, datetime as dt, importlib.util, json, os, shutil, sqlite3, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from corpus_env import CORPUS_ROOT, JS_REDOX_ROOT, REPO_ROOT
from analysis_contract import (ANALYSIS_CONTRACT, PREVIOUS_ANALYSIS_CONTRACT,
                               SEMANTIC_CONTRACT as SUS_CONTRACT, UNAFFECTED_SCANNER_ROW,
                               register_scanner_migration_proof)
from deob_contract import DEFAULT_MAX_ITERATIONS, DEOB_REFUSAL_PREFIX, classify_deob_failure, completion_status, run_deob, sha256_file
ROOT=REPO_ROOT
DEFAULT_CORPUS=CORPUS_ROOT; DEFAULT_DB=DEFAULT_CORPUS/'preclass/corpus.sqlite'; DEFAULT_CANDIDATES=DEFAULT_CORPUS/'preclass/candidates'
POST_CANDIDATE_NAMES=('known-invalid','known-residual','known-weak-signals','known-zero','untested-interesting','quick-focus','regressed-from-best','llm-review-zero','contract-rescan','deob-unfinished')
def utc_now(): return dt.datetime.now(dt.UTC).isoformat(timespec='microseconds')
def ensure_schema(db):
 db.executescript("""
 CREATE TABLE IF NOT EXISTS body_analysis_run(sha256 TEXT NOT NULL,analysis_contract TEXT NOT NULL,pipeline_id TEXT NOT NULL,observed_at TEXT NOT NULL,input_path TEXT NOT NULL,output_sha256 TEXT,output_bytes INTEGER,deob_changed INTEGER NOT NULL,deob_iterations INTEGER,transform_total INTEGER NOT NULL,transforms_json TEXT NOT NULL,deob_error TEXT,diagnostics INTEGER NOT NULL,fatal_error INTEGER NOT NULL,raw_signal_count INTEGER NOT NULL,raw_cluster_count INTEGER NOT NULL,raw_top_score INTEGER NOT NULL,raw_signal_kinds_json TEXT NOT NULL,actionable_signal_count INTEGER NOT NULL,actionable_cluster_count INTEGER NOT NULL,actionable_top_score INTEGER NOT NULL,actionable_signal_kinds_json TEXT NOT NULL,PRIMARY KEY(sha256,analysis_contract,pipeline_id));
 CREATE INDEX IF NOT EXISTS analysis_contract_idx ON body_analysis_run(analysis_contract,sha256);
 CREATE INDEX IF NOT EXISTS analysis_contract_observed_idx ON body_analysis_run(analysis_contract,observed_at DESC);
 CREATE INDEX IF NOT EXISTS analysis_residual_idx ON body_analysis_run(analysis_contract,fatal_error,actionable_top_score,actionable_signal_count);
 CREATE TABLE IF NOT EXISTS analysis_migration_state(
  analysis_contract TEXT PRIMARY KEY,
  previous_contract TEXT NOT NULL,
  pipeline_id TEXT NOT NULL,
  source_rows INTEGER NOT NULL,
  source_max_observed_at TEXT,
  updated_at TEXT NOT NULL
 );
 DROP VIEW IF EXISTS body_analysis_best;
 CREATE VIEW body_analysis_best AS SELECT * FROM (SELECT r.*,ROW_NUMBER() OVER(PARTITION BY sha256,analysis_contract ORDER BY fatal_error ASC,actionable_top_score ASC,actionable_signal_count ASC,actionable_cluster_count ASC,diagnostics ASC,transform_total DESC,observed_at DESC,pipeline_id DESC) AS _rank FROM body_analysis_run r) WHERE _rank=1;
 DROP VIEW IF EXISTS body_analysis_latest;
 CREATE VIEW body_analysis_latest AS SELECT * FROM (SELECT r.*,ROW_NUMBER() OVER(PARTITION BY sha256,analysis_contract ORDER BY observed_at DESC,pipeline_id DESC) AS _rank FROM body_analysis_run r) WHERE _rank=1;
 """)
 columns={r[1] for r in db.execute('PRAGMA table_info(body_analysis_run)')}
 additions={'parser_fatal_error':'INTEGER NOT NULL DEFAULT 0','analysis_complete':'INTEGER NOT NULL DEFAULT 1','parse_recovery':'TEXT','opaque_parse_spans_json':"TEXT NOT NULL DEFAULT '[]'",'deob_status':"TEXT NOT NULL DEFAULT 'unknown'",'deob_refusal_reason':'TEXT','deob_analysis_complete':'INTEGER CHECK(deob_analysis_complete IN (0,1))','deob_iteration_limit':'INTEGER','deob_completion':'TEXT'}
 for name,declaration in additions.items():
  if name not in columns: db.execute(f'ALTER TABLE body_analysis_run ADD COLUMN {name} {declaration}')
 prefix=DEOB_REFUSAL_PREFIX
 db.execute("""
 UPDATE body_analysis_run
 SET deob_status=CASE
   WHEN deob_error IS NULL THEN 'ok'
   WHEN deob_error LIKE 'timeout after %' THEN 'timeout'
   WHEN deob_error LIKE ? THEN 'refused'
   ELSE 'error'
 END
 WHERE deob_status='unknown'
 """,(prefix+'%',))
 db.execute("""
 UPDATE body_analysis_run
 SET deob_refusal_reason=trim(substr(deob_error,?))
 WHERE deob_status='refused' AND deob_refusal_reason IS NULL AND deob_error LIKE ?
 """,(len(prefix)+1,prefix+'%'))
 # Views created before ALTER expand SELECT * at query time in SQLite, but
 # recreate them so their stored SQL/provenance matches the current schema.
 db.executescript("""
 DROP VIEW IF EXISTS body_analysis_best;
 CREATE VIEW body_analysis_best AS SELECT * FROM (SELECT r.*,ROW_NUMBER() OVER(PARTITION BY sha256,analysis_contract ORDER BY fatal_error ASC,actionable_top_score ASC,actionable_signal_count ASC,actionable_cluster_count ASC,diagnostics ASC,transform_total DESC,observed_at DESC,pipeline_id DESC) AS _rank FROM body_analysis_run r) WHERE _rank=1;
 DROP VIEW IF EXISTS body_analysis_latest;
 CREATE VIEW body_analysis_latest AS SELECT * FROM (SELECT r.*,ROW_NUMBER() OVER(PARTITION BY sha256,analysis_contract ORDER BY observed_at DESC,pipeline_id DESC) AS _rank FROM body_analysis_run r) WHERE _rank=1;
 """)

INHERITED_PIPELINE_PREFIX = "inherited:"

def migrate_previous_contract(db):
 # Inherited evidence keeps its original engine/corpus pipeline and time.
 # It must never masquerade as an execution of the current engine.
 contract=ANALYSIS_CONTRACT
 migration_id=f'{INHERITED_PIPELINE_PREFIX}{PREVIOUS_ANALYSIS_CONTRACT}->{contract}'
 state=db.execute(
  'SELECT previous_contract,pipeline_id,source_rows,source_max_observed_at FROM analysis_migration_state WHERE analysis_contract=?',
  (contract,),
 ).fetchone()
 source_rows=db.execute('SELECT COUNT(*) FROM body_analysis_run WHERE analysis_contract=?',(PREVIOUS_ANALYSIS_CONTRACT,)).fetchone()[0]
 source_max=db.execute('SELECT MAX(observed_at) FROM body_analysis_run WHERE analysis_contract=?',(PREVIOUS_ANALYSIS_CONTRACT,)).fetchone()[0]
 if state==(PREVIOUS_ANALYSIS_CONTRACT,migration_id,source_rows,source_max): return 0
 register_scanner_migration_proof(db)
 before=db.total_changes
 with db:
  db.execute(f"""
  INSERT OR IGNORE INTO body_analysis_run(
   sha256,analysis_contract,pipeline_id,observed_at,input_path,output_sha256,output_bytes,
   deob_changed,deob_iterations,transform_total,transforms_json,deob_error,diagnostics,fatal_error,
   raw_signal_count,raw_cluster_count,raw_top_score,raw_signal_kinds_json,actionable_signal_count,
   actionable_cluster_count,actionable_top_score,actionable_signal_kinds_json,
   parser_fatal_error,analysis_complete,parse_recovery,opaque_parse_spans_json,deob_status,deob_refusal_reason,deob_analysis_complete,deob_iteration_limit,deob_completion)
  SELECT sha256,?, ? || ':' || pipeline_id || ':' || observed_at,observed_at,input_path,output_sha256,output_bytes,
   deob_changed,deob_iterations,transform_total,transforms_json,deob_error,diagnostics,fatal_error,
   raw_signal_count,raw_cluster_count,raw_top_score,raw_signal_kinds_json,actionable_signal_count,
   actionable_cluster_count,actionable_top_score,actionable_signal_kinds_json,
   parser_fatal_error,analysis_complete,parse_recovery,opaque_parse_spans_json,deob_status,deob_refusal_reason,deob_analysis_complete,deob_iteration_limit,deob_completion
  FROM (
   SELECT r.*,ROW_NUMBER() OVER(
    PARTITION BY sha256 ORDER BY observed_at DESC,pipeline_id DESC
   ) AS _rank
   FROM body_analysis_run r
   WHERE analysis_contract=?
  ) previous
  WHERE _rank=1 AND fatal_error=0
   AND deob_status IN ('ok','refused','preserved')
   AND parser_fatal_error=0
   AND analysis_complete!=0
   AND {UNAFFECTED_SCANNER_ROW}
   AND EXISTS(SELECT 1 FROM current_body c WHERE c.sha256=previous.sha256)
   AND scanner_input_unchanged(
    (SELECT output.representative_path FROM current_body output
     WHERE output.sha256=previous.output_sha256),
    previous.output_sha256
   )=1
   AND NOT EXISTS(
    SELECT 1 FROM body_representation_edge e
    WHERE e.transport_sha256=previous.sha256 AND e.evidence LIKE 'exact:%'
   )
  """,(contract,migration_id,PREVIOUS_ANALYSIS_CONTRACT))
  db.execute("""
  INSERT INTO analysis_migration_state(analysis_contract,previous_contract,pipeline_id,source_rows,source_max_observed_at,updated_at)
  VALUES(?,?,?,?,?,?)
  ON CONFLICT(analysis_contract) DO UPDATE SET
   previous_contract=excluded.previous_contract,
   pipeline_id=excluded.pipeline_id,
   source_rows=excluded.source_rows,
   source_max_observed_at=excluded.source_max_observed_at,
   updated_at=excluded.updated_at
  """,(contract,PREVIOUS_ANALYSIS_CONTRACT,migration_id,source_rows,source_max,utc_now()))
 return db.total_changes-before-1
def git_revision(repo):
 head=subprocess.run(['git','-C',str(repo),'rev-parse','HEAD'],text=True,capture_output=True,check=True).stdout.strip()
 dirty=subprocess.run(['git','-C',str(repo),'status','--porcelain','--untracked-files=all'],text=True,capture_output=True,check=True).stdout.strip()
 if dirty: raise SystemExit(f'working tree is dirty: {repo}; commit it or pass an explicit --pipeline-id')
 return head

def pipeline_id(explicit, max_iterations=DEFAULT_MAX_ITERATIONS, timeout=60.0):
 if explicit:
  if explicit.startswith(INHERITED_PIPELINE_PREFIX): raise SystemExit('pipeline ID uses reserved inherited-evidence prefix')
  return explicit
 corpus=git_revision(REPO_ROOT)
 engine=git_revision(JS_REDOX_ROOT)
 return f'corpus:{corpus};js-redox:{engine};iterations:{max_iterations};timeout:{timeout:g}'
def read_paths(args):
 p=args.paths_file if args.paths_file else args.candidate_dir/f'{args.candidate}.txt'; rows=[Path(x) for x in p.read_text().splitlines() if x.strip()]; return rows[:args.limit] if args.limit else rows
def parse_sus(stdout):
 payload=json.loads(stdout);
 if payload.get('schema')!=SUS_CONTRACT: raise RuntimeError(f"unexpected sus-scan schema: {payload.get('schema')!r}")
 files=payload.get('files') or []
 if len(files)!=1: raise RuntimeError(f'expected one sus-scan file report, got {len(files)}')
 return files[0]
def scan_fields(sus,scan_path):
 sp=subprocess.run([str(sus),'--json',str(scan_path)],text=True,capture_output=True)
 if sp.returncode!=0: raise RuntimeError(f'sus-scan failed for {scan_path}: {(sp.stderr or sp.stdout).strip()}')
 sf=parse_sus(sp.stdout)
 if Path(sf['input'])!=scan_path: raise RuntimeError(f'sus-scan returned a different input: {sf["input"]}')
 return {'diagnostics':int(sf.get('diagnostics') or 0),'parser_fatal_error':int(bool(sf.get('parser_fatal_error'))),'fatal_error':int(bool(sf.get('fatal_error'))),'analysis_complete':int(sf.get('analysis_complete',True) is not False),'parse_recovery':sf.get('parse_recovery'),'opaque_parse_spans_json':json.dumps(sf.get('opaque_parse_spans') or [],sort_keys=True,separators=(',',':')),'raw_signal_count':int(sf.get('signal_count') or 0),'raw_cluster_count':len(sf.get('clusters') or []),'raw_top_score':int(sf.get('top_score') or 0),'raw_signal_kinds_json':json.dumps(sf.get('signal_kinds') or {},sort_keys=True,separators=(',',':')),'actionable_signal_count':int(sf.get('actionable_signal_count') or 0),'actionable_cluster_count':len(sf.get('actionable_clusters') or []),'actionable_top_score':int(sf.get('actionable_top_score') or 0),'actionable_signal_kinds_json':json.dumps(sf.get('actionable_signal_kinds') or {},sort_keys=True,separators=(',',':'))}
def analyze_one(path,deob,sus,contract,pipeline,deob_timeout,max_iterations):
 input_sha=sha256_file(path)
 with tempfile.TemporaryDirectory(prefix='js-redox-progress-') as tmp:
  work=Path(tmp); output=work/f'{input_sha}.js'; report_path=work/'deob.json'
  deob_report,deob_status,deob_refusal_reason,deob_error=run_deob(deob,path,output,report_path,deob_timeout,max_iterations)
  scan_path=output if deob_status=='ok' else path
  transforms=dict((deob_report or {}).get('transforms') or {})
  completion=completion_status(deob_report) if deob_report is not None else None
  return {'sha256':input_sha,'analysis_contract':contract,'pipeline_id':pipeline,'observed_at':utc_now(),'input_path':str(path),'output_sha256':(deob_report or {}).get('output_sha256') or input_sha,'output_bytes':scan_path.stat().st_size,'deob_changed':int(bool((deob_report or {}).get('changed'))),'deob_iterations':(deob_report or {}).get('iterations'),'transform_total':sum(int(v) for v in transforms.values()),'transforms_json':json.dumps(transforms,sort_keys=True,separators=(',',':')),'deob_error':deob_error,'deob_status':deob_status,'deob_refusal_reason':deob_refusal_reason,'deob_analysis_complete':int(completion=='fixed_point') if completion is not None else None,'deob_iteration_limit':max_iterations,'deob_completion':completion,**scan_fields(sus,scan_path)}
def regrade_one(previous, retained_path, sus, scanner_sha):
 """Scan exact retained output bytes, retaining rather than rerunning deob evidence."""
 expected=previous['output_sha256']
 if previous['deob_status'] in ('refused','preserved') and expected!=previous['sha256']:
  raise RuntimeError('unmodified deobfuscation cannot have a distinct output hash')
 # The original successful pipeline scans a temporary .js; refusals scan
 # the input path. Preserve the same extension-based parser mode.
 suffix='.js' if previous['deob_status']=='ok' else Path(previous['input_path']).suffix
 with tempfile.TemporaryDirectory(prefix='js-redox-rescan-') as tmp:
  scan_path=Path(tmp)/('output'+suffix)
  shutil.copyfile(retained_path,scan_path)
  if sha256_file(scan_path)!=expected:
   raise RuntimeError(f'retained output hash mismatch: {retained_path}')
  if previous['output_bytes'] is not None and scan_path.stat().st_size!=previous['output_bytes']:
   raise RuntimeError(f'retained output length mismatch: {retained_path}')
  fields=scan_fields(sus,scan_path)
 provenance=json.dumps([previous['analysis_contract'],previous['pipeline_id'],previous['observed_at'],scanner_sha],separators=(',',':'))
 return {**previous,**fields,'analysis_contract':ANALYSIS_CONTRACT,'pipeline_id':f'{INHERITED_PIPELINE_PREFIX}rescan:{provenance}','observed_at':utc_now()}

def retained_regrade_jobs(db,paths,current_by_path):
 """Only missing current-contract grades can inherit a prior deob result."""
 by_hash={digest:path for path,digest in current_by_path.items()}
 seen=set(); jobs=[]; skipped={'existing':0,'unavailable':0,'duplicate':0}
 for path in paths:
  digest=current_by_path.get(str(path))
  if digest is None:
   skipped['unavailable']+=1
   continue
  if digest in seen:
   skipped['duplicate']+=1
   continue
  seen.add(digest)
  if db.execute('SELECT 1 FROM body_analysis_run WHERE sha256=? AND analysis_contract=? LIMIT 1',(digest,ANALYSIS_CONTRACT)).fetchone():
   skipped['existing']+=1
   continue
  cursor=db.execute("""
   SELECT * FROM body_analysis_run WHERE sha256=? AND analysis_contract=?
   ORDER BY observed_at DESC,pipeline_id DESC LIMIT 1
  """,(digest,PREVIOUS_ANALYSIS_CONTRACT))
  record=cursor.fetchone()
  if record is None:
   skipped['unavailable']+=1
   continue
  previous=dict(zip((column[0] for column in cursor.description),record))
  retained=by_hash.get(previous['output_sha256'])
  if previous['deob_status'] not in ('ok','refused','preserved') or retained is None or not Path(retained).is_file():
   skipped['unavailable']+=1
   continue
  jobs.append((path,previous,Path(retained)))
 return jobs,skipped

def write_row(db,row):
 keys=('sha256','analysis_contract','pipeline_id','observed_at','input_path','output_sha256','output_bytes','deob_changed','deob_iterations','transform_total','transforms_json','deob_error','diagnostics','fatal_error','raw_signal_count','raw_cluster_count','raw_top_score','raw_signal_kinds_json','actionable_signal_count','actionable_cluster_count','actionable_top_score','actionable_signal_kinds_json','parser_fatal_error','analysis_complete','parse_recovery','opaque_parse_spans_json','deob_status','deob_refusal_reason','deob_analysis_complete','deob_iteration_limit','deob_completion')
 columns=','.join(keys); placeholders=','.join('?' for _ in keys)
 updates=','.join(f'{k}=excluded.{k}' for k in keys if k not in ('sha256','analysis_contract','pipeline_id'))
 db.execute(f"INSERT INTO body_analysis_run({columns}) VALUES({placeholders}) ON CONFLICT(sha256,analysis_contract,pipeline_id) DO UPDATE SET {updates}",tuple(row.get(k) if k == "deob_completion" else row[k] for k in keys))

def refresh_candidate_lists(db,directory):
 spec=importlib.util.spec_from_file_location('catalog_builder',ROOT/'scripts/build-corpus-catalog.py'); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module.emit_candidates(db,directory,POST_CANDIDATE_NAMES,progress_contract=ANALYSIS_CONTRACT)
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--database',type=Path,default=DEFAULT_DB); ap.add_argument('--candidate-dir',type=Path,default=DEFAULT_CANDIDATES); src=ap.add_mutually_exclusive_group(); src.add_argument('--candidate',default='quick-focus'); src.add_argument('--paths-file',type=Path); ap.add_argument('--deobfuscate-safe',type=Path); ap.add_argument('--sus-scan',type=Path,required=True); ap.add_argument('--pipeline-id'); ap.add_argument('--scan-retained-outputs',action='store_true',help='Regrade exact retained previous-contract outputs without rerunning deobfuscation'); ap.add_argument('--force',action='store_true'); ap.add_argument('--skip-candidate-refresh',action='store_true'); ap.add_argument('--jobs',type=int,default=1); ap.add_argument('--deob-timeout-seconds',type=float,default=60.0); ap.add_argument('--limit',type=int,default=0); ap.add_argument('--max-iterations',type=int,default=DEFAULT_MAX_ITERATIONS); ap.add_argument('--nice',type=int,default=10); args=ap.parse_args()
 if args.max_iterations<1: raise SystemExit('--max-iterations must be >= 1')
 if args.jobs<1: raise SystemExit('--jobs must be >= 1')
 if args.deob_timeout_seconds<=0: raise SystemExit('--deob-timeout-seconds must be > 0')
 if args.nice: os.nice(args.nice)
 if args.scan_retained_outputs and (args.force or args.pipeline_id): raise SystemExit('--scan-retained-outputs derives its own provenance and cannot be forced or assigned a pipeline ID')
 if not args.scan_retained_outputs and args.deobfuscate_safe is None: ap.error('--deobfuscate-safe is required unless --scan-retained-outputs is selected')
 args.sus_scan=args.sus_scan.expanduser().resolve()
 if args.deobfuscate_safe is not None: args.deobfuscate_safe=args.deobfuscate_safe.expanduser().resolve()
 for b in ((args.sus_scan,) if args.scan_retained_outputs else (args.deobfuscate_safe,args.sus_scan)):
  if not b.is_file(): ap.error(f'missing analyzer binary: {b}')
 paths=read_paths(args); scanner_sha=sha256_file(args.sus_scan) if args.scan_retained_outputs else None; pipe=f'{INHERITED_PIPELINE_PREFIX}rescan:{scanner_sha}' if scanner_sha else pipeline_id(args.pipeline_id,args.max_iterations,args.deob_timeout_seconds); db=sqlite3.connect(args.database); ensure_schema(db); migrated=migrate_previous_contract(db);
 if migrated: print(f'analysis migrated={migrated} {PREVIOUS_ANALYSIS_CONTRACT}->{ANALYSIS_CONTRACT}',flush=True)
 current_by_path={r[1]:r[0] for r in db.execute('SELECT sha256, representative_path FROM current_body')}
 current=set(current_by_path.values()); requested=len(paths); done=0; errors=[]; skipped_unavailable=0; skipped_duplicate=0
 with ThreadPoolExecutor(max_workers=args.jobs) as pool:
  if args.scan_retained_outputs:
   jobs,skipped=retained_regrade_jobs(db,paths,current_by_path)
   skipped_unavailable=skipped['unavailable']; skipped_duplicate=skipped['duplicate']
   futures={pool.submit(regrade_one,previous,retained,args.sus_scan,scanner_sha):p for p,previous,retained in jobs}
  else:
   existing=set() if args.force else {r[0] for r in db.execute("SELECT sha256 FROM body_analysis_run WHERE analysis_contract=? AND pipeline_id=? AND deob_status!='error' AND deob_iteration_limit=?",(ANALYSIS_CONTRACT,pipe,args.max_iterations))}
   paths=[p for p in paths if current_by_path.get(str(p)) not in existing]
   futures={pool.submit(analyze_one,p,args.deobfuscate_safe,args.sus_scan,ANALYSIS_CONTRACT,pipe,args.deob_timeout_seconds,args.max_iterations):p for p in paths}
  scheduled=len(futures); skipped_existing=requested-scheduled-skipped_unavailable-skipped_duplicate
  for f in as_completed(futures):
   p=futures[f]
   try:
    row=f.result()
    if row['sha256'] not in current: raise RuntimeError(f"input hash is not in current corpus: {row['sha256']}")
    with db:
     if args.scan_retained_outputs:
      # Serialize the absence check with the insert: never replace fresh
      # evidence which appeared while the scanner ran.
      db.execute('BEGIN IMMEDIATE')
      if db.execute('SELECT 1 FROM body_analysis_run WHERE sha256=? AND analysis_contract=? LIMIT 1',(row['sha256'],ANALYSIS_CONTRACT)).fetchone(): continue
     write_row(db,row)
    done+=1
    if done%25==0: print(f'progress {done}/{scheduled}',flush=True)
   except Exception as exc: errors.append({'path':str(p),'error':repr(exc)})
 counts={} if args.skip_candidate_refresh else refresh_candidate_lists(db,args.candidate_dir); query='SELECT COUNT(*),SUM(fatal_error=0 AND actionable_top_score=0 AND actionable_signal_count=0),SUM(fatal_error=0 AND actionable_top_score=0 AND actionable_signal_count>0),SUM(fatal_error=0 AND actionable_top_score>0),SUM(fatal_error!=0) FROM {} WHERE analysis_contract=?'; best=db.execute(query.format('body_analysis_best'),(ANALYSIS_CONTRACT,)).fetchone(); latest=db.execute(query.format('body_analysis_latest'),(ANALYSIS_CONTRACT,)).fetchone()
 deob_status_counts={row[0]:int(row[1]) for row in db.execute('SELECT deob_status,COUNT(*) FROM body_analysis_latest WHERE analysis_contract=? GROUP BY deob_status',(ANALYSIS_CONTRACT,))}
 latest_inherited=db.execute('SELECT COUNT(*) FROM body_analysis_latest WHERE analysis_contract=? AND pipeline_id LIKE ?',(ANALYSIS_CONTRACT,INHERITED_PIPELINE_PREFIX+'%')).fetchone()[0]
 latest_rescanned=db.execute('SELECT COUNT(*) FROM body_analysis_latest WHERE analysis_contract=? AND pipeline_id LIKE ?',(ANALYSIS_CONTRACT,INHERITED_PIPELINE_PREFIX+'rescan:%')).fetchone()[0]
 completeness=db.execute('SELECT COUNT(CASE WHEN deob_analysis_complete=1 THEN 1 END),COUNT(CASE WHEN deob_analysis_complete=0 THEN 1 END),COUNT(CASE WHEN deob_analysis_complete IS NULL THEN 1 END) FROM body_analysis_latest WHERE analysis_contract=?',(ANALYSIS_CONTRACT,)).fetchone()
 report={'schema':'js-redox-corpus-progress/v1','analysis_contract':ANALYSIS_CONTRACT,'pipeline_id':pipe,'migrated_from_previous':migrated,'latest_inherited':latest_inherited,'latest_rescanned':latest_rescanned,'latest_fresh':int(latest[0] or 0)-latest_inherited,'max_iterations':args.max_iterations,'deob_analysis_complete':dict(zip(('complete','incomplete','unknown_or_not_run'),completeness)),'requested':requested,'scheduled':scheduled,'skipped_existing':skipped_existing,'skipped_unavailable':skipped_unavailable,'skipped_duplicate':skipped_duplicate,'scan_retained_outputs':args.scan_retained_outputs,'recorded':done,'errors':errors,'best_known':{'total':int(best[0] or 0),'zero_signals':int(best[1] or 0),'weak_signals':int(best[2] or 0),'residual':int(best[3] or 0),'invalid':int(best[4] or 0)},'latest':{'total':int(latest[0] or 0),'zero_signals':int(latest[1] or 0),'weak_signals':int(latest[2] or 0),'residual':int(latest[3] or 0),'invalid':int(latest[4] or 0)},'deob_status':deob_status_counts,'candidates':{n:counts[n] for n in ('known-invalid','known-residual','known-weak-signals','known-zero','untested-interesting','quick-focus','regressed-from-best','llm-review-zero','contract-rescan','deob-unfinished') if n in counts}}; print(json.dumps(report,indent=2)); db.close()
 if errors: raise SystemExit(1)
if __name__=='__main__': main()
