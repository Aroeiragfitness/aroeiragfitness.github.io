import json, os, sqlite3, sys, tempfile, unittest
from pathlib import Path
from backup import seal, open_backup, validate_sql
from legacy_migration import normalize_vault, parse_money_cents, valid_iso_date, FORMAT, VAULT_AAD, ITERATIONS
from migration_tool import stage
from import_bundle import import_bundle
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64
ROOT=Path(__file__).parent
SCHEMA=(ROOT/'schema.sql').read_text()

class RelationalSchemaTests(unittest.TestCase):
 def setUp(self):
  self.db=sqlite3.connect(':memory:'); self.db.row_factory=sqlite3.Row; self.db.execute('PRAGMA foreign_keys=ON'); self.db.executescript(SCHEMA)
  self.db.execute("INSERT INTO admins VALUES('admin-1','owner','salt','hash','PBKDF2-SHA256',600000,'owner',1,'2026-01-01','2026-01-01')")
  self.db.execute("INSERT INTO students(id,lifecycle_status,private_data_ciphertext,private_data_iv,created_at,updated_at) VALUES('student-1','active','cipher','iv','2026-01-01','2026-01-01')")
  self.db.execute("INSERT INTO students(id,lifecycle_status,private_data_ciphertext,private_data_iv,created_at,updated_at) VALUES('student-2','active','cipher','iv','2026-01-01','2026-01-01')")
  self.db.execute("INSERT INTO plans(id,name,amount_cents,billing_period,created_at,updated_at) VALUES('plan-1','Mensal',6990,'month','2026','2026')")
  self.db.execute("INSERT INTO memberships(id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,status,created_at,updated_at) VALUES('member-1','student-1','plan-1','Mensal',6990,'month','active','2026','2026')")
  self.db.execute("INSERT INTO monthly_charges(id,membership_id,period_key,due_on,amount_cents,status,created_at,updated_at) VALUES('charge-1','member-1','2026-12','2026-12-10',6990,'open','2026','2026')")
  self.db.commit()
 def payment(self,id='pay-1',key='key-payment-00000001',amount=6990,student='student-1'):
  self.db.execute("INSERT INTO payments(id,student_id,membership_id,amount_cents,received_at,method,idempotency_key,recorded_by,created_at,updated_at) VALUES(?,?,NULL,?,'2026-12-01T12:00:00Z','pix',?,'admin-1','2026','2026')",(id,student,amount,key))
 def test_schema_and_foreign_keys(self):
  tables={r[0] for r in self.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
  expected={'students','plans','memberships','monthly_charges','payments','payment_allocations','payment_reversals','payment_allocation_reversals','auth_challenges','auth_rate_limits','physical_assessments','admins','admin_sessions','settings','audit_log','legacy_records','migration_runs','migration_findings','migration_verification'}
  self.assertTrue(expected <= tables)
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO memberships(id,student_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,status,created_at,updated_at) VALUES('bad','missing','bad',1,'month','active','x','x')")
 def test_migration_commit_requires_all_manifest_checks(self):
  self.db.execute("INSERT INTO migration_runs(id,source_format,source_digest,status,started_at,report_json) VALUES(?,? ,?,'staged','2026','{}')",('run-incomplete','test','d'*64))
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("UPDATE migration_runs SET status='committed',report_json='{}' WHERE id='run-incomplete'")
  self.assertEqual(self.db.execute("SELECT status FROM migration_runs WHERE id='run-incomplete'").fetchone()[0],'staged')
 def test_amounts_are_integer_cents(self):
  self.assertEqual(parse_money_cents('R$ 1.234,56'),123456); self.assertEqual(parse_money_cents(69.9),6990)
  self.assertIsNone(parse_money_cents('69,999')); self.assertIsNone(parse_money_cents(-3)); self.assertIsNone(parse_money_cents(69.999))
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO plans(id,name,amount_cents,billing_period,created_at,updated_at) VALUES('bad','Bad',69.9,'month','x','x')")
 def test_payment_idempotency_and_immutable_history(self):
  self.payment()
  with self.assertRaises(sqlite3.IntegrityError): self.payment(id='pay-2')
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("DELETE FROM payments WHERE id='pay-1'")
  self.db.execute("UPDATE payments SET notes_ciphertext='rotated-ciphertext' WHERE id='pay-1'")
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("UPDATE payments SET amount_cents=1 WHERE id='pay-1'")
 def test_charge_month_unique_and_due_edit_does_not_create_payment(self):
  self.db.execute("UPDATE memberships SET next_due_on='2027-01-10' WHERE id='member-1'")
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM payments').fetchone()[0],0)
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO monthly_charges(id,membership_id,period_key,due_on,amount_cents,created_at,updated_at) VALUES('charge-2','member-1','2026-12','2026-12-11',6990,'x','x')")
 def test_allocation_prevents_overpayment_and_cross_student(self):
  self.payment()
  self.db.execute("INSERT INTO payment_allocations VALUES('alloc-1','pay-1','charge-1',5000,'allocation-idem-0001','2026')")
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO payment_allocations VALUES('alloc-2','pay-1','charge-1',1991,'allocation-idem-0002','2026')")
  self.db.execute("INSERT INTO memberships(id,student_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,status,created_at,updated_at) VALUES('member-2','student-2','Other',200,'month','active','2026','2026')")
  self.db.execute("INSERT INTO monthly_charges(id,membership_id,period_key,due_on,amount_cents,created_at,updated_at) VALUES('charge-2','member-2','2026-12','2026-12-10',200,'2026','2026')")
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO payment_allocations VALUES('alloc-3','pay-1','charge-2',100,'allocation-idem-0003','2026')")
 def test_reversal_is_immutable_and_bounded(self):
  self.payment(); self.db.execute("INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at) VALUES('rev-1','pay-1',2000,'2026-12-02','cipher','digest','reversal-idem-0001','admin-1','2026')")
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at) VALUES('rev-2','pay-1',5000,'2026-12-02','cipher','digest','reversal-idem-0002','admin-1','2026')")
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("UPDATE payment_reversals SET amount_cents=1 WHERE id='rev-1'")
  self.db.execute("UPDATE payment_reversals SET reason_ciphertext='rotated-ciphertext' WHERE id='rev-1'")
  status=self.db.execute("SELECT net_received_cents,calculated_status FROM v_payment_net_received WHERE id='pay-1'").fetchone()
  self.assertEqual(tuple(status),(4990,'partially_refunded'))
  self.db.execute("INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at) VALUES('rev-2','pay-1',4990,'2026-12-03','cipher','digest2','reversal-idem-0002','admin-1','2026')")
  status=self.db.execute("SELECT net_received_cents,calculated_status FROM v_payment_net_received WHERE id='pay-1'").fetchone()
  self.assertEqual(tuple(status),(0,'refunded'))
 def test_reversal_reopens_allocated_charge_without_deleting_payment(self):
  self.payment()
  self.db.execute("INSERT INTO payment_allocations VALUES('alloc-1','pay-1','charge-1',6990,'allocation-idem-0001','2026')")
  self.db.execute("INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at) VALUES('rev-1','pay-1',3000,'2026-12-02','cipher','digest','reversal-idem-0001','admin-1','2026')")
  self.db.execute("INSERT INTO payment_allocation_reversals VALUES('ar-1','rev-1','alloc-1',3000,'alloc-rev-idem-000001','2026')")
  self.payment(id='pay-2',key='key-payment-00000002',amount=2000)
  self.db.execute("INSERT INTO payment_allocations VALUES('alloc-2','pay-2','charge-1',2000,'allocation-idem-0002','2026')")
  row=self.db.execute("SELECT allocated_cents,balance_cents,calculated_status FROM v_monthly_charge_balance WHERE id='charge-1'").fetchone()
  self.assertEqual(tuple(row),(5990,1000,'partial'))
  self.assertEqual(self.db.execute("SELECT COUNT(*) FROM payments WHERE id='pay-1'").fetchone()[0],1)
  with self.assertRaises(sqlite3.IntegrityError): self.db.execute("INSERT INTO payment_allocation_reversals VALUES('ar-2','rev-1','alloc-1',5000,'alloc-rev-idem-000002','2026')")
 def test_batch_failure_rolls_back(self):
  self.db.execute('BEGIN')
  try:
   self.payment()
   self.db.execute("INSERT INTO payments(id,student_id,amount_cents,received_at,method,idempotency_key,recorded_by,created_at,updated_at) VALUES('bad','missing',100,'2026','pix','key-payment-00000002','admin-1','2026','2026')")
  except sqlite3.IntegrityError: self.db.rollback()
  self.assertEqual(self.db.execute('SELECT COUNT(*) FROM payments').fetchone()[0],0)

class LegacyMigrationTests(unittest.TestCase):
 def test_preserve_unknown_fields_legacy_and_findings(self):
  source={'students':[{'id':1,'name':'Joana','plan':'Mensal','value':'69,90','due':'2026-12-15','paymentHistory':[{'date':'2026-11-15','value':'69,90','month':'NOV/2026'},{'date':'2026-11-15','value':'69,90','month':'NOV/2026'},{'date':'bad','value':'x'}],'evaluations':[{'id':4,'date':'2026-10-01','peso':'60','newUnknownMetric':'x'},{'id':4,'date':'2026-10-02','peso':'61'}],'unknownObject':{'kept':True}}, {'id':1,'name':'Duplicate','customField':7}], 'history':[{'unknownRoot':True}],'lastUpdate':'2026-11-24T17:55:58.810Z'}
  x=normalize_vault(source)
  self.assertEqual(x['summary']['source_students'],2); self.assertEqual(x['summary']['normalized_students'],2)
  self.assertNotEqual(x['students'][0]['id'],x['students'][1]['id'])
  self.assertEqual(x['summary']['valid_payments'],2); self.assertEqual(x['summary']['valid_payment_cents'],13980)
  self.assertEqual(x['summary']['assessments'],2); self.assertGreaterEqual(x['summary']['blocking_findings'],1)
  archive=json.dumps(x['archive'],ensure_ascii=False)
  self.assertIn('unknownObject',archive); self.assertIn('newUnknownMetric',archive); self.assertIn('unknownRoot',archive)
  source_paths=[a['source_path'] for a in x['archive']]
  self.assertEqual(len(source_paths),len(set(source_paths)))
  assessment_ids=[a['id'] for a in x['assessments']]
  self.assertEqual(len(assessment_ids),len(set(assessment_ids)))
 def test_stable_repeatable_ids_and_validators(self):
  d={'students':[{'id':'A','name':'N','plan':'Plano Mensal','value':'10,00'}],'history':[]}
  a=normalize_vault(d); b=normalize_vault(d)
  self.assertEqual(a['students'][0]['id'],b['students'][0]['id']); self.assertEqual(a['payments'],b['payments'])
  self.assertTrue(valid_iso_date('2026-02-28')); self.assertFalse(valid_iso_date('2026-02-30'))
  with self.assertRaises(ValueError): normalize_vault({'students':[]})
  life=normalize_vault({'students':[{'id':1,'name':'Legacy pending','status':'Pendente','due':'2020-01-01'},{'id':2,'name':'Explicit inactive','active':0},{'id':3,'name':'Archived','lifecycleStatus':'arquivado'}],'history':[]})
  self.assertEqual([x['lifecycle_status'] for x in life['students']],['active','inactive','archived'])
  self.assertTrue(any(f['code']=='LIFECYCLE_STATUS_REQUIRES_REVIEW' for f in life['findings']))
  self.assertEqual(life['summary']['valid_payments'],0)
 def test_encrypted_vault_to_encrypted_migration_bundle(self):
  password='synthetic-vault-password'; app_key=os.urandom(32); salt=os.urandom(16); iv=os.urandom(12)
  data={'students':[{'id':7,'name':'Synthetic Secret Name','email':'synthetic@example.invalid','plan':'Mensal','value':'69,90','due':'2026-12-15','paymentHistory':[{'date':'2026-11-15','value':'69,90','month':'NOVEMBRO'}],'evaluations':[{'id':1,'date':'2026-10-10','peso':'71','customSensitive':'retained'}]}],'history':[{'old':'legacy'}],'lastUpdate':'2026-11-24T17:55:58.810Z'}
  kdf=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=ITERATIONS); key=kdf.derive(password.encode())
  ciphertext=AESGCM(key).encrypt(iv,json.dumps(data,separators=(',',':')).encode(),VAULT_AAD)
  envelope={'format':FORMAT,'version':1,'kdf':'PBKDF2-SHA256','iterations':ITERATIONS,'salt':base64.b64encode(salt).decode(),'iv':base64.b64encode(iv).decode(),'ciphertext':base64.b64encode(ciphertext).decode(),'cloudRevision':91}
  with tempfile.TemporaryDirectory() as td:
   backup=Path(td)/'vault.json'; out=Path(td)/'bundle.json'; backup.write_text(json.dumps(envelope))
   report=stage(backup,password,base64.b64encode(app_key).decode(),out,'91')
   raw=out.read_bytes(); self.assertNotIn(b'Synthetic Secret Name',raw); self.assertNotIn(b'synthetic@example.invalid',raw)
   box=json.loads(raw); aad=b'AroeiraRelationalMigration:v1:'+box['source_digest'].encode()
   plaintext=AESGCM(app_key).decrypt(base64.b64decode(box['iv']),base64.b64decode(box['ciphertext']),aad)
   bundle=json.loads(plaintext); summary=bundle['normalized']['summary']
   self.assertEqual(summary['source_students'],1); self.assertEqual(summary['valid_payments'],1); self.assertEqual(summary['assessments'],1)
   self.assertEqual(bundle['normalized']['payments'][0]['received_at'],'2026-11-15')
   self.assertEqual(bundle['source_revision'],'91'); self.assertIn('customSensitive',json.dumps(bundle['normalized']['archive']))
   root_meta=[a for a in bundle['normalized']['archive'] if a['entity_type']=='legacy_root_metadata'];self.assertTrue(any(a['payload']['key']=='lastUpdate' for a in root_meta))
   self.assertTrue(report['ok'])
   dbpath=Path(td)/'isolated.sqlite'; con=sqlite3.connect(dbpath);con.execute('PRAGMA foreign_keys=ON');con.executescript(SCHEMA)
   con.execute("INSERT INTO admins VALUES('test-admin','owner','salt','hash','PBKDF2-SHA256',600000,'owner',1,'2026','2026')");con.commit();con.close()
   imported=import_bundle(dbpath,out,base64.b64encode(app_key).decode(),'test-admin');self.assertTrue(imported['ok']);self.assertFalse(imported['duplicate'])
   self.assertEqual(imported['report']['imported']['students'],1);self.assertEqual(imported['report']['imported']['payments'],1);self.assertEqual(imported['report']['imported']['physical_assessments'],1)
   con=sqlite3.connect(dbpath);student_row=con.execute('SELECT id,private_data_ciphertext,private_data_iv FROM students').fetchone();archive_row=con.execute("SELECT migration_run_id,source_path,payload_ciphertext,payload_iv FROM legacy_records WHERE source_path='root/history'").fetchone()
   self.assertNotIn('Synthetic Secret Name',student_row[1]);self.assertNotIn('unknownRoot',archive_row[2]);self.assertEqual(con.execute('SELECT lifecycle_status FROM students').fetchone()[0],'active');self.assertEqual(con.execute("SELECT COUNT(*) FROM migration_findings WHERE finding_code='LIFECYCLE_STATUS_REQUIRES_REVIEW'").fetchone()[0],1)
   private=AESGCM(app_key).decrypt(base64.b64decode(student_row[2]),base64.b64decode(student_row[1]),b'AroeiraRelational:v1:'+student_row[0].encode());self.assertEqual(json.loads(private)['name'],'Synthetic Secret Name')
   archive_plain=AESGCM(app_key).decrypt(base64.b64decode(archive_row[3]),base64.b64decode(archive_row[2]),f'AroeiraRelational:v1:legacy:{archive_row[0]}:{archive_row[1]}'.encode());self.assertIn('old',json.loads(archive_plain)[0])
   self.assertEqual(con.execute('SELECT COUNT(*) FROM students').fetchone()[0],1);self.assertEqual(con.execute('SELECT COUNT(*) FROM monthly_charges').fetchone()[0],0);con.close()
   replay=import_bundle(dbpath,out,base64.b64encode(app_key).decode(),'test-admin');self.assertTrue(replay['duplicate'])
   con=sqlite3.connect(dbpath);self.assertEqual(con.execute('SELECT COUNT(*) FROM students').fetchone()[0],1);self.assertEqual(con.execute('SELECT COUNT(*) FROM payments').fetchone()[0],1);con.close()

class BackupTests(unittest.TestCase):
 def test_encrypted_backup_roundtrip_and_integrity(self):
  sql=b'CREATE TABLE t(id INTEGER PRIMARY KEY,value TEXT); INSERT INTO t VALUES(1,"synthetic");'
  box=seal(sql,'a-long-synthetic-passphrase-123')
  out,meta=open_backup(box,'a-long-synthetic-passphrase-123')
  self.assertEqual(out,sql); self.assertEqual(validate_sql(out),'ok'); self.assertEqual(meta['record_counts'],{'t':1}); self.assertEqual(meta['schema_version'],None); self.assertEqual(len(meta['schema_fingerprint_sha256']),64)
  with self.assertRaises(Exception): open_backup(box,'wrong-passphrase')
  damaged=bytearray(box); damaged[-4]^=1
  with self.assertRaises(Exception): open_backup(bytes(damaged),'a-long-synthetic-passphrase-123')
 def test_restore_creates_equivalent_isolated_database(self):
  sql=b'CREATE TABLE sample(id INTEGER PRIMARY KEY, amount_cents INTEGER); INSERT INTO sample VALUES(1,6990);'
  restored,_=open_backup(seal(sql,'synthetic-safe-passphrase-678'), 'synthetic-safe-passphrase-678')
  con=sqlite3.connect(':memory:'); con.executescript(restored.decode()); self.assertEqual(con.execute('SELECT SUM(amount_cents) FROM sample').fetchone()[0],6990); con.close()
 def test_full_relational_recovery_checks_foreign_keys_and_financial_totals(self):
  db=sqlite3.connect(':memory:');db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON');db.executescript(SCHEMA)
  db.execute("INSERT INTO admins VALUES('owner-fixture','owner','salt','hash','PBKDF2-SHA256',600000,'owner',1,'2026','2026')")
  db.execute("INSERT INTO students(id,lifecycle_status,private_data_ciphertext,private_data_iv,created_at,updated_at) VALUES('student-fixture','active','cipher','iv','2026','2026')")
  db.execute("INSERT INTO plans(id,name,amount_cents,billing_period,created_at,updated_at) VALUES('plan-fixture','Mensal',6990,'month','2026','2026')")
  db.execute("INSERT INTO memberships(id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,status,created_at,updated_at) VALUES('membership-fixture','student-fixture','plan-fixture','Mensal',6990,'month','active','2026','2026')")
  db.execute("INSERT INTO monthly_charges(id,membership_id,period_key,due_on,amount_cents,created_at,updated_at) VALUES('charge-fixture','membership-fixture','2026-12','2026-12-10',6990,'2026','2026')")
  db.execute("INSERT INTO payments(id,student_id,membership_id,amount_cents,received_at,method,idempotency_key,recorded_by,created_at,updated_at) VALUES('payment-fixture','student-fixture','membership-fixture',6990,'2026-12-01T12:00:00Z','pix','fixture-payment-key-0001','owner-fixture','2026','2026')")
  db.execute("INSERT INTO payment_allocations VALUES('allocation-fixture','payment-fixture','charge-fixture',6990,'fixture-allocation-key-01','2026')")
  db.execute("INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at) VALUES('reversal-fixture','payment-fixture',1990,'2026-12-02','cipher','digest','fixture-reversal-key-0001','owner-fixture','2026')")
  db.execute("INSERT INTO payment_allocation_reversals VALUES('allocation-reversal-fixture','reversal-fixture','allocation-fixture',1990,'fixture-alloc-reversal-01','2026')")
  db.execute("INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id) VALUES('audit-fixture','owner-fixture','payment','payment-fixture','received','2026','request-fixture')")
  def literal(value):
   if value is None:return 'NULL'
   if isinstance(value,bytes):return "X'"+value.hex()+"'"
   if isinstance(value,str):return "'"+value.replace("'","''")+"'"
   return str(value)
  lines=[SCHEMA]
  for table in [line.split('CREATE TABLE IF NOT EXISTS ',1)[1].split(' ',1)[0].split('(',1)[0] for line in SCHEMA.splitlines() if line.startswith('CREATE TABLE IF NOT EXISTS ')]:
   rows=db.execute('SELECT * FROM "'+table+'"').fetchall()
   columns=[x[1] for x in db.execute('PRAGMA table_info("'+table+'")')]
   for row in rows:lines.append('INSERT INTO "'+table+'" ('+','.join('"'+c+'"' for c in columns)+') VALUES ('+','.join(literal(v) for v in row)+');')
  sql=('\n'.join(lines)).encode();box=seal(sql,'synthetic-full-backup-passphrase-2026');clear,meta=open_backup(box,'synthetic-full-backup-passphrase-2026')
  self.assertEqual(meta['foreign_key_violations'],0);self.assertEqual(meta['financial_totals_cents'],{'charges_cents':6990,'payments_gross_cents':6990,'reversals_cents':1990,'allocations_cents':6990,'allocation_reversals_cents':1990,'payments_net_cents':5000,'allocations_net_cents':5000})
  recovered=sqlite3.connect(':memory:');recovered.execute('PRAGMA foreign_keys=ON');recovered.executescript(clear.decode());self.assertEqual(recovered.execute('PRAGMA integrity_check').fetchone()[0],'ok');self.assertEqual(recovered.execute('PRAGMA foreign_key_check').fetchall(),[]);self.assertEqual(recovered.execute('SELECT net_received_cents FROM v_payment_net_received WHERE id=?',('payment-fixture',)).fetchone()[0],5000);self.assertEqual(recovered.execute('SELECT balance_cents FROM v_monthly_charge_balance WHERE id=?',('charge-fixture',)).fetchone()[0],1990)
  db.close();recovered.close()

if __name__=='__main__': unittest.main(verbosity=2)
