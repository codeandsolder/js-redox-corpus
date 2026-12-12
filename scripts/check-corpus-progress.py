#!/usr/bin/env python3
from __future__ import annotations
import hashlib, importlib.util, json, os, sqlite3, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; BUILDER=ROOT/'scripts/build-corpus-catalog.py'; SEMANTIC=ROOT/'scripts/build-corpus-semantic-index.py'; UPDATER=ROOT/'scripts/update-corpus-progress.py'; SAMPLER=ROOT/'scripts/check-corpus-classifier-sample.py'
def main():
 with tempfile.TemporaryDirectory(prefix='js-redox-progress-test-') as tmp:
  w=Path(tmp); captures=w/'captures'; cap=captures/'0001-popunder-ads-test'; (cap/'resources').mkdir(parents=True); (cap/'runtime-scripts').mkdir(); (cap/'recorder-manifest.json').write_text('{}\n')
  raw=b"while(true){switch(x){case 1:eval('x');break;}}"; sha=hashlib.sha256(raw).hexdigest(); body='resources/a.js'; (cap/body).write_bytes(raw)
  invalid=b"INVALID_SENTINEL (x===1"; invalid_sha=hashlib.sha256(invalid).hexdigest(); invalid_body='resources/b.js'; (cap/invalid_body).write_bytes(invalid)
  weak=b"WEAK_SENTINEL"; weak_sha=hashlib.sha256(weak).hexdigest(); weak_body='resources/c.js'; (cap/weak_body).write_bytes(weak)
  (cap/'network.json').write_text(json.dumps([
   {'url':'https://x.example/a.js','resourceType':'Script','mimeType':'application/javascript','body':{'sha256':sha,'path':body,'size':len(raw)}},
   {'url':'https://x.example/b.js','resourceType':'Script','mimeType':'application/javascript','body':{'sha256':invalid_sha,'path':invalid_body,'size':len(invalid)}},
   {'url':'https://x.example/c.js','resourceType':'Script','mimeType':'application/javascript','body':{'sha256':weak_sha,'path':weak_body,'size':len(weak)}},
  ])); (cap/'runtime-scripts.json').write_text('[]')
  db=w/'catalog.sqlite'; cand=w/'candidates'; summary=w/'summary.json'
  subprocess.run([sys.executable,str(BUILDER),'--captures',str(captures),'--database',str(db),'--candidate-dir',str(cand),'--summary',str(summary),'--jobs','1'],check=True,stdout=subprocess.PIPE,text=True)
  deob=w/'deob'; deob.write_text("""#!/usr/bin/env python3
import hashlib,json,shutil,sys
from pathlib import Path
assert sys.argv[1]=="source"; a=sys.argv[2:]; inp=Path(a[0]); out=Path(a[1]); report=Path(a[a.index('--report')+1]); raw=inp.read_bytes(); out.write_bytes(raw+b" "); sha=hashlib.sha256(raw).hexdigest(); out_sha=hashlib.sha256(out.read_bytes()).hexdigest(); report.write_text(json.dumps({'schema':'js-safe-deobfuscate/v4','source_mode':'auto','safe_static_only':True,'presentation_formatted':False,'runtime_semantics_preserved_by_design':True,'input_sha256':sha,'output_sha256':out_sha,'analysis_source_sha256':out_sha,'changed':True,'iterations':2,'analysis':{'status':'validated','completion':{'status':'fixed_point'}},'transforms':{'constant_fold':3}}))
"""); deob.chmod(0o755)
  sus=w/'sus'; sus.write_text("""#!/usr/bin/env python3
import json,sys
path=sys.argv[-1]; text=open(path,errors='replace').read(); fatal='INVALID_SENTINEL' in text; weak='WEAK_SENTINEL' in text; print(json.dumps({'schema':'js-sus-scan/v10','files':[{'input':path,'bytes':1,'diagnostics':int(fatal),'fatal_error':fatal,'signal_count':0 if fatal else (1 if weak else 5),'signal_kinds':{} if fatal else ({'base64_call_arg':1} if weak else {'eval':2}),'top_score':0 if fatal or weak else 17,'clusters':[] if fatal or weak else [{'score':17}],'actionable_signal_count':0 if fatal else (1 if weak else 3),'actionable_signal_kinds':{} if fatal else ({'base64_call_arg':1} if weak else {'dynamic_code_call':3}),'actionable_top_score':0 if fatal or weak else 15,'actionable_clusters':[] if fatal or weak else [{'score':15}]}]}))
"""); sus.chmod(0o755)
  sus_v11=w/'sus-v11'; sus_v11.write_text(sus.read_text().replace('js-sus-scan/v10','js-sus-scan/v11')); sus_v11.chmod(0o755)
  semantic=subprocess.run([sys.executable,str(SEMANTIC),'--database',str(db),'--candidate-dir',str(cand),'--sus-scan',str(sus_v11),'--chunk-size','1','--nice','0'],check=True,text=True,capture_output=True)
  sem_report=json.loads(semantic.stdout[semantic.stdout.index('{'):]); assert sem_report['newly_scanned']==3,sem_report; assert sem_report['current_actionable']==1,sem_report; assert sem_report['current_weak_signals']==1,sem_report; assert sem_report['current_invalid']==1,sem_report
  assert (cand/'semantic-actionable.txt').read_text().strip()==str(cap/body)
  assert (cand/'semantic-invalid.txt').read_text().strip()==str(cap/invalid_body)
  assert (cand/'semantic-weak-signals.txt').read_text().strip()==str(cap/weak_body)
  assert (cand/'quick-focus.txt').read_text().strip()==str(cap/body)
  semantic2=subprocess.run([sys.executable,str(SEMANTIC),'--database',str(db),'--candidate-dir',str(cand),'--sus-scan',str(sus_v11),'--chunk-size','1','--nice','0'],check=True,text=True,capture_output=True)
  assert 'semantic pending=0' in semantic2.stdout,semantic2.stdout
  # v10 -> v11 migration requires complete unaffected evidence and exact source identity.
  raw_migration_db=w/'raw-migration.sqlite'; src=sqlite3.connect(db); raw_db=sqlite3.connect(raw_migration_db); src.backup(raw_db); src.close()
  raw_db.execute("INSERT OR REPLACE INTO body_semantic_scan SELECT sha256,'js-sus-scan/v10',scanned_at,diagnostics,fatal_error,raw_signal_count,raw_cluster_count,raw_top_score,raw_signal_kinds_json,actionable_signal_count,actionable_cluster_count,actionable_top_score,actionable_signal_kinds_json,decode_encoding,decode_source,decode_had_errors,decode_uncertain,parser_fatal_error,analysis_complete,parse_recovery,opaque_parse_spans_json FROM body_semantic_scan WHERE scan_contract='js-sus-scan/v11'")
  raw_db.execute("DELETE FROM body_semantic_scan WHERE scan_contract='js-sus-scan/v11'")
  raw_db.execute("UPDATE body_semantic_scan SET raw_signal_kinds_json=?, actionable_signal_kinds_json=?, raw_signal_count=0, actionable_signal_count=0 WHERE sha256=? AND scan_contract='js-sus-scan/v10'",('{}','{}',sha))
  dynamic_call=json.dumps({},separators=(',',':'))
  raw_db.execute("UPDATE body_semantic_scan SET raw_signal_kinds_json=?, actionable_signal_kinds_json=?, fatal_error=0, parser_fatal_error=0, analysis_complete=0 WHERE sha256=? AND scan_contract='js-sus-scan/v10'",(dynamic_call,dynamic_call,invalid_sha))
  dynamic_ctor=json.dumps({'mba_helper':1},separators=(',',':'))
  raw_db.execute("UPDATE body_semantic_scan SET raw_signal_kinds_json=?, actionable_signal_kinds_json=?, raw_signal_count=1, actionable_signal_count=1 WHERE sha256=? AND scan_contract='js-sus-scan/v10'",(dynamic_ctor,dynamic_ctor,weak_sha))
  raw_db.commit()
  spec=importlib.util.spec_from_file_location('semantic_index',SEMANTIC); semantic_index=importlib.util.module_from_spec(spec); spec.loader.exec_module(semantic_index)
  assert semantic_index.migrate_previous_contract(raw_db)==1
  migrated_raw={r[0] for r in raw_db.execute("SELECT sha256 FROM body_semantic_scan WHERE scan_contract='js-sus-scan/v11'")}
  assert migrated_raw=={sha},migrated_raw
  assert semantic_index.migrate_previous_contract(raw_db)==0
  raw_db.close()
  from analysis_contract import MIGRATION_CHUNK_BYTES, scanner_input_unchanged
  from analysis_contract import unaffected_numeric_helper_inventory
  for raw,raw_count,act,act_count,expected in [
   ('{}',0,'{}',0,1),
   ('{"bitwise_mix":4,"eval":1}',5,'{"eval":1}',1,1),
   ('{"mba_helper":1}',1,'{}',0,0),
   ('{}',1,'{}',0,0),
   ('{"eval":1}',1,'{"eval":2}',2,0),
   ('{"eval":1,"eval":1}',1,'{}',0,0),
   ('{"eval":true}',1,'{}',0,0),
   ('{"eval":null}',0,'{}',0,0),
   ('[]',0,'{}',0,0),
   ('{',0,'{}',0,0),
  ]:
   assert unaffected_numeric_helper_inventory(raw,raw_count,act,act_count)==expected
  witness=w/'scanner-byte-witness.js'
  for data, expected in [
   (b'let x=1;',1),
   (b'let x=1; if(x===1){}',1),
   (b'x'*(MIGRATION_CHUNK_BYTES-1)+b'!=1',1),
   (b'x'*(MIGRATION_CHUNK_BYTES-1)+b'==1',1),
   ('if(x===1){}'.encode('utf-16'),0),
   (b'let x=1;\xff',0),
  ]:
   witness.write_bytes(data)
   assert scanner_input_unchanged(str(witness),hashlib.sha256(data).hexdigest())==expected
   assert scanner_input_unchanged(str(witness),'0'*64)==0
  witness.unlink()
  assert scanner_input_unchanged(str(witness),sha)==0
  # v7 -> v8 post-grade migration uses the exact scanned output hash.
  migration_db=w/'migration.sqlite'; src=sqlite3.connect(db); dst=sqlite3.connect(migration_db); src.backup(dst); src.close()
  spec=importlib.util.spec_from_file_location('progress_updater',UPDATER); updater=importlib.util.module_from_spec(spec); spec.loader.exec_module(updater)
  updater.ensure_schema(dst)
  base={'analysis_contract':updater.PREVIOUS_ANALYSIS_CONTRACT,'pipeline_id':'old-pipeline','observed_at':'2026-01-01T00:00:00+00:00','output_sha256':sha,'output_bytes':len(raw),'deob_changed':0,'deob_iterations':1,'transform_total':0,'transforms_json':'{}','deob_error':None,'deob_status':'ok','deob_refusal_reason':None,'diagnostics':0,'fatal_error':0,'raw_signal_count':0,'raw_cluster_count':1,'raw_top_score':10,'raw_signal_kinds_json':'{}','actionable_signal_count':0,'actionable_cluster_count':1,'actionable_top_score':10,'parser_fatal_error':0,'analysis_complete':1,'parse_recovery':None,'opaque_parse_spans_json':'[]','deob_analysis_complete':None,'deob_iteration_limit':None}
  cases=[(sha,cap/body,{}),(invalid_sha,cap/invalid_body,{}),(weak_sha,cap/weak_body,{'mba_helper':2})]
  with dst:
   for case_sha,case_path,kinds in cases:
    row=dict(base); row.update({'sha256':case_sha,'input_path':str(case_path),'output_sha256':case_sha,'actionable_signal_kinds_json':json.dumps(kinds,separators=(',',':')),'actionable_signal_count':sum(kinds.values()),'raw_signal_kinds_json':json.dumps(kinds,separators=(',',':')),'raw_signal_count':sum(kinds.values())})
    if case_sha==invalid_sha: row['analysis_complete']=0
    updater.write_row(dst,row)
  migrated=updater.migrate_previous_contract(dst)
  assert migrated==1,migrated
  migrated_shas={r[0] for r in dst.execute('SELECT sha256 FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,))}
  assert migrated_shas=={sha},migrated_shas
  inherited=dst.execute('SELECT pipeline_id,observed_at FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,)).fetchone()
  assert inherited[0].startswith(updater.INHERITED_PIPELINE_PREFIX) and ':old-pipeline:' in inherited[0],inherited
  assert inherited[1]==base['observed_at'],inherited
  assert dst.execute('SELECT deob_analysis_complete FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,)).fetchone()==(None,)
  assert dst.execute("SELECT COUNT(*) FROM body_analysis_run WHERE analysis_contract=? AND pipeline_id='current-pipeline'",(updater.ANALYSIS_CONTRACT,)).fetchone()[0]==0
  rescan_dir=w/'contract-candidates'; counts=updater.refresh_candidate_lists(dst,rescan_dir)
  assert counts['contract-rescan']==2,counts
  assert set((rescan_dir/'contract-rescan.txt').read_text().splitlines())=={str(cap/invalid_body),str(cap/weak_body)}
  assert updater.migrate_previous_contract(dst)==0
  # If a previously excluded v7 row is later replaced by a healthy unaffected
  # result, a subsequent migration invocation must pick it up exactly once.
  row=dict(base); row.update({'sha256':invalid_sha,'input_path':str(cap/invalid_body),'output_sha256':sha,'observed_at':'2026-01-02T00:00:00+00:00','actionable_signal_kinds_json':'{}','actionable_signal_count':0,'raw_signal_kinds_json':'{}','raw_signal_count':0})
  with dst: updater.write_row(dst,row)
  assert updater.migrate_previous_contract(dst)==1
  migrated_shas={r[0] for r in dst.execute('SELECT sha256 FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,))}
  assert migrated_shas=={sha,invalid_sha},migrated_shas
  assert updater.migrate_previous_contract(dst)==0
  assert updater.migrate_previous_contract(dst)==0
  assert dst.execute('SELECT COUNT(*) FROM body_analysis_run WHERE analysis_contract=? AND pipeline_id=?',(updater.ANALYSIS_CONTRACT,'future-pipeline')).fetchone()[0]==0
  # Fresh evidence has its own identity, and wins the latest view even after migration.
  fresh=dict(base); fresh.update({'sha256':sha,'input_path':str(cap/body),'analysis_contract':updater.ANALYSIS_CONTRACT,'pipeline_id':'current-pipeline','observed_at':'2026-02-01T00:00:00+00:00','actionable_signal_kinds_json':'{}'})
  with dst: updater.write_row(dst,fresh)
  assert updater.migrate_previous_contract(dst)==0
  assert dst.execute('SELECT pipeline_id FROM body_analysis_latest WHERE sha256=? AND analysis_contract=?',(sha,updater.ANALYSIS_CONTRACT)).fetchone()==('current-pipeline',)
  assert dst.execute('SELECT COUNT(*) FROM body_analysis_run WHERE sha256=? AND analysis_contract=?',(sha,updater.ANALYSIS_CONTRACT)).fetchone()[0]==2
  try:
   updater.pipeline_id('inherited:forged')
  except SystemExit:
   pass
  else:
   raise AssertionError('reserved inheritance prefix accepted as a fresh pipeline')
  dst.close()
  for label,overrides in [
   ('deob-timeout',{'deob_error':'timeout after 60s','deob_status':'timeout'}),
   ('deob-error',{'deob_error':'some tool failure','deob_status':'error'}),
   ('missing-output',{'output_sha256':None}),
   ('unknown-output',{'output_sha256':'f'*64}),
   ('parser-incomplete',{'deob_error':'Error: source rejected by safe deobfuscation: parse-failure','deob_status':'refused','deob_refusal_reason':'parse-failure','parser_fatal_error':1,'analysis_complete':0,'parse_recovery':'browser-legacy-call-assignment'}),
  ]:
   bad_db=w/f'migration-{label}.sqlite'; src=sqlite3.connect(db); bad=sqlite3.connect(bad_db); src.backup(bad); src.close(); updater.ensure_schema(bad)
   row=dict(base); row.update({'sha256':sha,'input_path':str(cap/body),'actionable_signal_kinds_json':'{}','actionable_signal_count':0,'raw_signal_kinds_json':'{}','raw_signal_count':0}); row.update(overrides)
   with bad: updater.write_row(bad,row)
   assert updater.migrate_previous_contract(bad)==0,label
   assert bad.execute('SELECT COUNT(*) FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,)).fetchone()[0]==0,label
   bad.close()
  # Scanner-only migration must use the exact retained output, not the input.
  rescan_db=w/'retained-rescan.sqlite'; src=sqlite3.connect(db); dst=sqlite3.connect(rescan_db); src.backup(dst); src.close(); updater.ensure_schema(dst)
  old_kinds=json.dumps({'mba_helper':1})
  old=dict(base); old.update({'sha256':sha,'input_path':str(cap/body),'output_sha256':weak_sha,'output_bytes':len(weak),'deob_changed':1,'deob_analysis_complete':1,'deob_iteration_limit':64,'raw_signal_kinds_json':old_kinds,'actionable_signal_kinds_json':old_kinds})
  missing={**old,'sha256':weak_sha,'input_path':str(cap/weak_body),'output_sha256':'f'*64}
  with dst:
   updater.write_row(dst,old); updater.write_row(dst,missing)
  dst.close()
  retained_paths=w/'retained-paths.txt'; retained_paths.write_text(str(cap/body)+'\n'+str(cap/weak_body)+'\n')
  command=[sys.executable,str(UPDATER),'--database',str(rescan_db),'--candidate-dir',str(cand),'--paths-file',str(retained_paths),'--sus-scan',str(sus_v11),'--scan-retained-outputs','--skip-candidate-refresh','--nice','0']
  cp=subprocess.run(command,check=True,text=True,capture_output=True)
  report=json.loads(cp.stdout[cp.stdout.index('{'):]); assert report['recorded']==1 and report['skipped_unavailable']==1,report
  assert report['latest_inherited']==1 and report['latest_rescanned']==1 and report['latest_fresh']==0,report
  dst=sqlite3.connect(rescan_db)
  inherited=dst.execute('SELECT pipeline_id,output_sha256,transform_total,actionable_signal_kinds_json,deob_analysis_complete,deob_iteration_limit FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,)).fetchone()
  assert json.loads(inherited[0].removeprefix('inherited:rescan:'))==[old['analysis_contract'],old['pipeline_id'],old['observed_at'],updater.sha256_file(sus_v11)],inherited
  assert inherited[1:]==(weak_sha,old['transform_total'],'{"base64_call_arg":1}',1,64),inherited
  assert dst.execute('SELECT COUNT(*) FROM body_analysis_run WHERE analysis_contract=?',(updater.PREVIOUS_ANALYSIS_CONTRACT,)).fetchone()==(2,)
  dst.close()
  cp=subprocess.run(command,check=True,text=True,capture_output=True)
  report=json.loads(cp.stdout[cp.stdout.index('{'):]); assert report['recorded']==0 and report['skipped_existing']==1 and report['skipped_unavailable']==1,report
  # The exact copy, parser extension, and provenance are independently checked.
  mode_scan=w/'mode-scan'; mode_scan.write_text(sus_v11.read_text().replace("path=sys.argv[-1];","path=sys.argv[-1]; assert path.endswith('.js');")); mode_scan.chmod(0o755)
  assert updater.regrade_one({**old,'input_path':'original.cjs'},cap/weak_body,mode_scan,updater.sha256_file(mode_scan))['output_sha256']==weak_sha
  try:
   updater.regrade_one(old,cap/body,mode_scan,updater.sha256_file(mode_scan))
  except RuntimeError as exc:
   assert 'hash mismatch' in str(exc),exc
  else:
   raise AssertionError('mismatched retained output accepted')
  assert updater.classify_deob_failure('timeout after 60s')==('timeout',None)
  assert updater.classify_deob_failure('Error: source rejected by safe deobfuscation: dynamic-with-scope')==('refused','dynamic-with-scope')
  assert updater.classify_deob_failure('other failure')==('error',None)
  refusal_db=w/'migration-refusal.sqlite'; src=sqlite3.connect(db); refusal=sqlite3.connect(refusal_db); src.backup(refusal); src.close(); updater.ensure_schema(refusal)
  row=dict(base); row.update({'sha256':sha,'input_path':str(cap/body),'deob_error':'Error: source rejected by safe deobfuscation: dynamic-with-scope','deob_status':'refused','deob_refusal_reason':'dynamic-with-scope','actionable_signal_kinds_json':'{}','actionable_signal_count':0,'raw_signal_kinds_json':'{}','raw_signal_count':0})
  with refusal: updater.write_row(refusal,row)
  assert updater.migrate_previous_contract(refusal)==1
  migrated=refusal.execute('SELECT deob_status,deob_refusal_reason FROM body_analysis_run WHERE analysis_contract=?',(updater.ANALYSIS_CONTRACT,)).fetchone()
  assert migrated==('refused','dynamic-with-scope'),migrated
  refusal.close()
  paths=w/'paths.txt'; paths.write_text(str(cap/body)+'\n')
  invalid_paths=w/'invalid-paths.txt'; invalid_paths.write_text(str(cap/invalid_body)+'\n')
  weak_paths=w/'weak-paths.txt'; weak_paths.write_text(str(cap/weak_body)+'\n')
  # Fresh runs must name their analyzers; missing inputs cannot silently select stale binaries.
  for tool, extra, expected in [(SEMANTIC, [], '--sus-scan'), (SAMPLER, [], '--sus-scan'), (UPDATER, ['--sus-scan',str(sus_v11)], '--deobfuscate-safe')]:
   cp=subprocess.run([sys.executable,str(tool),'--database',str(w/'must-not-create.sqlite'),*extra],text=True,capture_output=True)
   assert cp.returncode==2 and expected in cp.stderr,(tool,cp.stderr)
   assert not (w/'must-not-create.sqlite').exists()
  # Operational failures and mismatched proof artifacts cannot become grades.
  for label, script in [
   ('exit', '#!/bin/sh\nexit 2\n'),
   ('missing', '#!/bin/sh\nexit 0\n'),
   ('hash', deob.read_text().replace("'output_sha256':out_sha", "'output_sha256':'invalid'")),
   ('missing-completeness',deob.read_text().replace(",'completion':{'status':'fixed_point'}","")),
   ('guarantee', deob.read_text().replace("'presentation_formatted':False", "'presentation_formatted':True")),
  ]:
   broken=w/f'deob-{label}'; broken.write_text(script); broken.chmod(0o755)
   cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(broken),'--sus-scan',str(sus_v11),'--pipeline-id',f'broken-{label}','--nice','0'],text=True,capture_output=True)
   report=json.loads(cp.stdout)
   assert cp.returncode==1 and report['recorded']==0 and len(report['errors'])==1,(label,report)
   with sqlite3.connect(db) as con:
    assert con.execute('SELECT COUNT(*) FROM body_analysis_run WHERE pipeline_id=?',(f'broken-{label}',)).fetchone()[0]==0
  cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(deob),'--sus-scan',str(sus_v11),'--pipeline-id','test-p1','--nice','0'],check=True,text=True,capture_output=True)
  report=json.loads(cp.stdout); assert report['recorded']==1,report; assert report['latest_inherited']==0 and report['latest_fresh']==1,report; assert report['scheduled']==1,report; assert report['deob_status'].get('ok')==1,report; assert report['skipped_existing']==0,report; assert report['best_known']['residual']==1,report
  cp2=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(deob),'--sus-scan',str(sus_v11),'--pipeline-id','test-p1','--nice','0'],check=True,text=True,capture_output=True)
  report2=json.loads(cp2.stdout); assert report2['requested']==1,report2; assert report2['scheduled']==0,report2; assert report2['skipped_existing']==1,report2; assert report2['recorded']==0,report2
  invalid_cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(invalid_paths),'--deobfuscate-safe',str(deob),'--sus-scan',str(sus_v11),'--pipeline-id','test-p1','--nice','0'],check=True,text=True,capture_output=True)
  invalid_report=json.loads(invalid_cp.stdout); assert invalid_report['recorded']==1,invalid_report; assert invalid_report['best_known']['invalid']==1,invalid_report; assert invalid_report['best_known']['residual']==1,invalid_report
  weak_cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(weak_paths),'--deobfuscate-safe',str(deob),'--sus-scan',str(sus_v11),'--pipeline-id','test-p1','--nice','0'],check=True,text=True,capture_output=True)
  weak_report=json.loads(weak_cp.stdout); assert weak_report['recorded']==1,weak_report; assert weak_report['best_known']['weak_signals']==1,weak_report; assert weak_report['best_known']['residual']==1,weak_report; assert weak_report['best_known']['invalid']==1,weak_report
  con=sqlite3.connect(db); row=con.execute('SELECT actionable_top_score,actionable_signal_count,transform_total FROM body_analysis_best WHERE sha256=?',(sha,)).fetchone(); assert row==(15,3,3),row; con.close()
  assert (cand/'known-invalid.txt').read_text().strip()==str(cap/invalid_body)
  assert (cand/'known-weak-signals.txt').read_text().strip()==str(cap/weak_body)
  assert report['deob_analysis_complete']=={'complete':1,'incomplete':0,'unknown_or_not_run':0},report
  partial=w/'deob-partial';partial.write_text(deob.read_text().replace("'status':'fixed_point'","'status':'iteration_limit'"));partial.chmod(0o755)
  incomplete_cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(partial),'--sus-scan',str(sus_v11),'--pipeline-id','test-incomplete','--max-iterations','2','--nice','0'],check=True,text=True,capture_output=True)
  incomplete=json.loads(incomplete_cp.stdout)
  assert incomplete['deob_analysis_complete']=={'complete':2,'incomplete':1,'unknown_or_not_run':0},incomplete
  assert (cand/'deob-unfinished.txt').read_text().strip()==str(cap/body)
  with sqlite3.connect(db) as con:
   assert con.execute("SELECT analysis_complete,deob_analysis_complete,deob_iteration_limit FROM body_analysis_latest WHERE sha256=?",(sha,)).fetchone()==(1,0,2)
  assert (cand/'known-residual.txt').read_text().strip()==str(cap/body); assert (cand/'quick-focus.txt').read_text().strip()==str(cap/body)
  # A preserved source is not a validated fixed point, even when scanning succeeds.
  preserved=w/'deob-preserved'; preserved.write_text(deob.read_text().replace('out.write_bytes(raw+b" ")','out.write_bytes(raw)').replace("'changed':True,'iterations':2,'analysis':{'status':'validated','completion':{'status':'fixed_point'}},'transforms':{'constant_fold':3}","'changed':False,'iterations':0,'analysis':{'status':'preserved','reason':'browser-legacy-call-assignment'},'transforms':{}")); preserved.chmod(0o755)
  preserved_cp=subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(preserved),'--sus-scan',str(sus_v11),'--pipeline-id','test-preserved','--nice','0'],check=True,text=True,capture_output=True)
  with sqlite3.connect(db) as con:
   assert con.execute("SELECT deob_status,deob_refusal_reason,deob_analysis_complete,deob_completion,output_sha256 FROM body_analysis_latest WHERE sha256=?",(sha,)).fetchone()==('preserved','browser-legacy-call-assignment',0,'preserved',sha)
  assert (cand/'deob-unfinished.txt').read_text().strip()==str(cap/body)
  cycle=w/'deob-cycle'; cycle.write_text(deob.read_text().replace("'completion':{'status':'fixed_point'}","'completion':{'status':'cycle','cycle':{'first_seen_iteration':0,'repeated_at_iteration':2,'period':2,'source_sha256':out_sha}}")); cycle.chmod(0o755)
  subprocess.run([sys.executable,str(UPDATER),'--database',str(db),'--candidate-dir',str(cand),'--paths-file',str(paths),'--deobfuscate-safe',str(cycle),'--sus-scan',str(sus_v11),'--pipeline-id','test-cycle','--nice','0'],check=True,text=True,capture_output=True)
  with sqlite3.connect(db) as con:
   assert con.execute("SELECT deob_status,deob_analysis_complete,deob_completion FROM body_analysis_latest WHERE sha256=?",(sha,)).fetchone()==('ok',0,'cycle')
  sample=subprocess.run([sys.executable,str(SAMPLER),'--database',str(db),'--sus-scan',str(sus_v11),'--sample-per-stratum','1'],check=True,text=True,capture_output=True); sampled=json.loads(sample.stdout); assert sampled['schema']=='js-redox-corpus-classifier-sample/v2',sampled
  print('PASS: corpus progress records post-deob semantic residuals and refreshes focus candidates')
if __name__=='__main__': main()
