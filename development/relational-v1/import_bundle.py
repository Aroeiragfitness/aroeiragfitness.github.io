"""Idempotent offline rehearsal importer for encrypted relational bundles.

It writes only to an explicitly supplied local SQLite database. It never connects
 to Cloudflare; remote deployment/import still requires a separately reviewed D1
adapter, backup gate and explicit production approval.
"""
from __future__ import annotations
import argparse, base64, hashlib, json, os, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from legacy_migration import encrypt_payload

NAMESPACE=uuid.UUID('c8bcb5be-5e8c-42dd-8456-8130d5f72d82')
def now_iso(): return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def stable_import_id(run_id,source_path): return str(uuid.uuid5(NAMESPACE,f'{run_id}:{source_path}'))
def _decode_key(value):
    key=base64.b64decode(value,validate=True)
    if len(key)!=32: raise ValueError('APP_DATA_KEY must decode to 32 bytes')
    return key
def decrypt_bundle(path,key):
    box=json.loads(Path(path).read_text(encoding='utf-8'))
    if box.get('format')!='aroeira-relational-migration-bundle' or box.get('version')!=1 or box.get('algorithm')!='AES-256-GCM': raise ValueError('unsupported migration bundle')
    digest=box.get('source_digest','')
    if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest): raise ValueError('invalid source digest')
    iv=base64.b64decode(box['iv'],validate=True);cipher=base64.b64decode(box['ciphertext'],validate=True)
    if len(iv)!=12 or len(cipher)<16: raise ValueError('malformed encrypted migration bundle')
    plain=AESGCM(key).decrypt(iv,cipher,b'AroeiraRelationalMigration:v1:'+digest.encode())
    payload=json.loads(plain)
    if payload.get('source_digest')!=digest or not isinstance(payload.get('normalized'),dict): raise ValueError('bundle metadata mismatch')
    return payload

def _validate(payload,admin_id):
    n=payload['normalized']; required=('students','plans','memberships','payments','assessments','archive','findings','summary')
    if any(not isinstance(n.get(k),list if k!='summary' else dict) for k in required): raise ValueError('invalid normalized bundle shape')
    if not isinstance(admin_id,str) or not admin_id: raise ValueError('admin_id is required')
    ids={}
    for entity in ('students','plans','memberships','payments','assessments'):
        rows=n[entity]; seen=set()
        for row in rows:
            if not isinstance(row,dict) or not isinstance(row.get('id'),str) or not row['id']: raise ValueError(f'invalid {entity} row')
            if row['id'] in seen: raise ValueError(f'duplicate {entity} id')
            seen.add(row['id'])
        ids[entity]=seen
    if any(m.get('student_id') not in ids['students'] or m.get('plan_id') not in ids['plans'] for m in n['memberships']): raise ValueError('membership relationship missing')
    if any(p.get('student_id') not in ids['students'] or (p.get('membership_id') and p['membership_id'] not in ids['memberships']) for p in n['payments']): raise ValueError('payment relationship missing')
    if any(a.get('student_id') not in ids['students'] for a in n['assessments']): raise ValueError('assessment relationship missing')
    for row in n['plans']:
        if type(row.get('amount_cents')) is not int or row['amount_cents']<0 or row.get('billing_period') not in {'day','week','month','year','custom'} or type(row.get('active',1)) not in (bool,int) or row.get('active',1) not in (0,1,False,True): raise ValueError('invalid plan values')
    for row in n['memberships']:
        if not isinstance(row.get('price_cents_snapshot'),int) or row['price_cents_snapshot']<0 or row.get('status') not in {'active','paused','ended'}: raise ValueError('invalid membership values')
    for row in n['payments']:
        if type(row.get('amount_cents')) is not int or row['amount_cents']<=0 or row.get('method') not in {'pix','cash','card','transfer','other','legacy_unknown'}: raise ValueError('invalid payment values')
    source_paths=[x.get('source_path') for x in n['archive']]
    if any(not isinstance(x,str) or not x for x in source_paths) or len(source_paths)!=len(set(source_paths)): raise ValueError('invalid or duplicate archive paths')
    if any(not isinstance(x,dict) or x.get('severity') not in {'info','review','blocking'} or not isinstance(x.get('code'),str) or not isinstance(x.get('source_path'),str) for x in n['findings']): raise ValueError('invalid migration finding')
    summary=n['summary']
    if int(summary.get('source_students',-1))!=len(n['students']) or int(summary.get('plans',-1))!=len(n['plans']) or int(summary.get('memberships',-1))!=len(n['memberships']) or int(summary.get('valid_payments',-1))!=len(n['payments']) or int(summary.get('assessments',-1))!=len(n['assessments']): raise ValueError('bundle counts do not match rows')
    if int(summary.get('valid_payment_cents',-1))!=sum(int(x['amount_cents']) for x in n['payments']): raise ValueError('payment total does not match rows')

def import_bundle(database,bundle_path,app_key_b64,admin_id):
    key=_decode_key(app_key_b64);payload=decrypt_bundle(bundle_path,key);_validate(payload,admin_id)
    source_digest=payload['source_digest'];n=payload['normalized'];run_id=str(uuid.uuid5(NAMESPACE,f'migration:{source_digest}'));now=now_iso()
    db=sqlite3.connect(database);db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON');db.execute('BEGIN IMMEDIATE')
    try:
        existing=db.execute('SELECT id,status,report_json FROM migration_runs WHERE source_digest=?',(source_digest,)).fetchone()
        if existing and existing['status']=='committed':
            report=json.loads(existing['report_json']);db.rollback();return {'ok':True,'duplicate':True,'migration_run_id':existing['id'],'report':report}
        if existing: raise ValueError('source digest already exists in non-committed state; review required')
        db.execute("INSERT INTO migration_runs(id,source_format,source_revision,source_digest,status,started_at,report_json) VALUES(?,?,?,?,?,?,?)",
          (run_id,payload.get('source_format','unknown'),str(payload.get('source_revision')) if payload.get('source_revision') is not None else None,source_digest,'staged',now,'{}'))
        for row in n['plans']:
            db.execute("INSERT INTO plans(id,legacy_name_key,name,amount_cents,billing_period,period_count,active,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
              (row['id'],row.get('legacy_name_key'),row['name'],int(row['amount_cents']),row['billing_period'],int(row.get('period_count',1)),int(bool(row.get('active',1))),now,now))
        for row in n['students']:
            enc=encrypt_payload(row['private_data'],key,row['id'])
            db.execute("INSERT INTO students(id,legacy_id,lifecycle_status,private_data_ciphertext,private_data_iv,encryption_version,created_at,updated_at) VALUES(?,?,? ,?,?,?, ?,?)",
              (row['id'],row.get('legacy_id'),row.get('lifecycle_status','active'),enc['ciphertext'],enc['iv'],enc['encryption_version'],now,now))
        for row in n['memberships']:
            plan=next(p for p in n['plans'] if p['id']==row['plan_id'])
            db.execute("INSERT INTO memberships(id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,period_count_snapshot,starts_on,ends_on,next_due_on,status,legacy_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (row['id'],row['student_id'],row['plan_id'],row['plan_name_snapshot'],int(row['price_cents_snapshot']),row['billing_period_snapshot'],int(plan.get('period_count',1)),row.get('starts_on'),row.get('ends_on'),row.get('next_due_on'),row.get('status','active'),row.get('legacy_id'),now,now))
        for row in n['payments']:
            db.execute("INSERT INTO payments(id,student_id,membership_id,amount_cents,currency,received_at,method,status,idempotency_key,recorded_by,created_at,updated_at,legacy_id) VALUES(?,?,?,?,'BRL',?,?,?, ?,?,?,?,?)",
              (row['id'],row['student_id'],row.get('membership_id'),int(row['amount_cents']),row['received_at'],row.get('method','legacy_unknown'),row.get('status','received'),row['idempotency_key'],admin_id,now,now,row.get('legacy_id')))
        for row in n['assessments']:
            enc=encrypt_payload(row['measurements'],key,row['id'])
            db.execute("INSERT INTO physical_assessments(id,student_id,assessed_on,measurements_ciphertext,measurements_iv,encryption_version,recorded_by,created_at,legacy_id) VALUES(?,?,?,?,?,?,?,?,?)",
              (row['id'],row['student_id'],row['assessed_on'],enc['ciphertext'],enc['iv'],enc['encryption_version'],admin_id,now,row.get('legacy_id')))
        for row in n['archive']:
            enc=encrypt_payload(row.get('payload'),key,f"legacy:{run_id}:{row['source_path']}")
            db.execute("INSERT INTO legacy_records(id,migration_run_id,entity_type,legacy_entity_id,source_path,payload_ciphertext,payload_iv,encryption_version,payload_digest,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (stable_import_id(run_id,row['source_path']),run_id,row['entity_type'],row.get('legacy_entity_id'),row['source_path'],enc['ciphertext'],enc['iv'],enc['encryption_version'],enc['payload_digest'],now))
        for i,row in enumerate(n['findings']):
            enc=encrypt_payload(row,key,f"finding:{run_id}:{i}")
            db.execute("INSERT INTO migration_findings(id,migration_run_id,severity,finding_code,source_path,details_ciphertext,created_at) VALUES(?,?,?,?,?,?,?)",
              (stable_import_id(run_id,f"finding:{i}"),run_id,row['severity'],row['code'],row['source_path'],json.dumps(enc,separators=(',',':')),now))
        expected={
          'students':('students',[x['id'] for x in n['students']]),
          'plans':('plans',[x['id'] for x in n['plans']]),
          'memberships':('memberships',[x['id'] for x in n['memberships']]),
          'payments':('payments',[x['id'] for x in n['payments']]),
          'physical_assessments':('physical_assessments',[x['id'] for x in n['assessments']]),
          'legacy_records':('legacy_records',[stable_import_id(run_id,x['source_path']) for x in n['archive']]),
          'migration_findings':('migration_findings',[stable_import_id(run_id,f'finding:{i}') for i,_ in enumerate(n['findings'])])}
        local={};
        for label,(table,ids) in expected.items():
            found=[]
            for start in range(0,len(ids),500):
                chunk=ids[start:start+500];placeholders=','.join('?' for _ in chunk)
                found.extend(r[0] for r in db.execute(f'SELECT id FROM {table} WHERE id IN ({placeholders})',chunk).fetchall())
            if len(found)!=len(ids): raise ValueError(f'post-import row verification failed: {label}')
            local[label]=len(found)
        verification={
          'students':([x['id'] for x in n['students']],0),
          'plans':([x['id'] for x in n['plans']],0),
          'memberships':([x['id'] for x in n['memberships']],0),
          'payments':([x['id'] for x in n['payments']],int(n['summary']['valid_payment_cents'])),
          'physical_assessments':([x['id'] for x in n['assessments']],0),
          'legacy_records':([stable_import_id(run_id,x['source_path']) for x in n['archive']],0),
          'migration_findings':([stable_import_id(run_id,f'finding:{i}') for i,_ in enumerate(n['findings'])],0)}
        for entity,(ids,total) in verification.items():
            db.execute('INSERT INTO migration_verification(migration_run_id,entity_type,expected_ids_json,expected_count,expected_cents) VALUES(?,?,?,?,?)',(run_id,entity,json.dumps(ids,separators=(',',':')),len(ids),total))
        fk=db.execute('PRAGMA foreign_key_check').fetchone()
        if fk: raise ValueError('post-import foreign-key verification failed')
        payment_ids=[x['id'] for x in n['payments']];imported_total=0
        for start in range(0,len(payment_ids),500):
            chunk=payment_ids[start:start+500];placeholders=','.join('?' for _ in chunk)
            imported_total+=int(db.execute(f'SELECT COALESCE(SUM(amount_cents),0) FROM payments WHERE id IN ({placeholders})',chunk).fetchone()[0])
        if imported_total!=int(n['summary']['valid_payment_cents']): raise ValueError('post-import financial total verification failed')
        report={'source_digest':source_digest,'source_revision':payload.get('source_revision'),'imported':local,'valid_payment_cents':imported_total,'blocking_findings':int(n['summary'].get('blocking_findings',0))}
        db.execute("INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,after_digest) VALUES(?,?,?,?,?,?,?,?)",
          (str(uuid.uuid4()),admin_id,'migration',run_id,'staged_import_committed',now,str(uuid.uuid4()),source_digest))
        db.execute("UPDATE migration_runs SET status='committed',finished_at=?,report_json=? WHERE id=?",
          (now,json.dumps(report,separators=(',',':')),run_id))
        db.commit();return {'ok':True,'duplicate':False,'migration_run_id':run_id,'report':report}
    except Exception:
        db.rollback();raise
    finally: db.close()

def main():
    p=argparse.ArgumentParser(description='Import an encrypted bundle into a local isolated SQLite rehearsal database; never connects to D1.')
    p.add_argument('--database',required=True);p.add_argument('--bundle',required=True);p.add_argument('--admin-id',required=True)
    a=p.parse_args();key=os.environ.get('APP_DATA_KEY')
    if not key: raise SystemExit('APP_DATA_KEY must be provided in a private environment')
    print(json.dumps(import_bundle(a.database,a.bundle,key,a.admin_id),ensure_ascii=False,indent=2))
if __name__=='__main__':main()
