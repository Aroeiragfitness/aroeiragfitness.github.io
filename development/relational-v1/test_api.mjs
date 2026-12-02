import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile, rm } from 'node:fs/promises';
import { createHash, randomBytes } from 'node:crypto';
import worker from './worker.js';
import { bootstrapOwner, loginWithPassword, derivePasswordVerifier } from './auth-client.js';

class LocalHeaders {
  constructor(initial={}) { this.map=new Map(); if(initial?.entries) { for(const [k,v] of initial.entries()) this.set(k,v); } else for(const [k,v] of Object.entries(initial||{})) this.set(k,v); }
  set(k,v){this.map.set(String(k).toLowerCase(),String(v))}
  get(k){return this.map.get(String(k).toLowerCase())||null}
  entries(){return this.map.entries()}
}
class LocalRequest {
  constructor(input,init={}) { this.url=typeof input==='string'?input:input.url; this.method=init.method||input.method||'GET'; this.headers=new LocalHeaders(init.headers||input.headers||{}); this._body=init.body===undefined?(input._body||''):String(init.body); }
  async text(){return this._body}
}
class LocalResponse {
  constructor(body=null,init={}){this.body=body;this.status=init.status||200;this.ok=this.status>=200&&this.status<300;this.headers=new LocalHeaders(init.headers||{})}
  async text(){return this.body==null?'':String(this.body)}
  async json(){return JSON.parse(await this.text())}
}
globalThis.Headers=LocalHeaders; globalThis.Request=LocalRequest; globalThis.Response=LocalResponse;

const DBFILE='/tmp/aroeira-relational-api-e2e.sqlite';
const bridge=new URL('./sqlite_bridge.py',import.meta.url).pathname;
const schema=await readFile(new URL('./schema.sql',import.meta.url),'utf8');
await rm(DBFILE,{force:true});
function py(payload){
 globalThis.__lastDbSql=payload.sql||(payload.statements?.length?payload.statements.at(-1).sql:'');
 const r=spawnSync('python3',[bridge],{input:JSON.stringify({...payload,db:payload.db||DBFILE}),encoding:'utf8'});
 let value; try{value=JSON.parse(r.stdout)}catch{throw new Error(`SQLite bridge failed: ${r.stderr} ${r.stdout}`)}
 if(r.status!==0||!value.ok){globalThis.__lastDbError=value.error||r.stderr;throw new Error(value.error||r.stderr||'sqlite bridge error')}
 return value.result;
}
py({op:'init',schema});
class Statement{
 constructor(sql,args=[],dbfile=DBFILE){this.sql=sql;this.args=args;this.dbfile=dbfile}
 bind(...args){return new Statement(this.sql,args,this.dbfile)}
 async first(){return py({op:'execute',sql:this.sql,args:this.args,db:this.dbfile}).rows[0]||null}
 async all(){const r=py({op:'execute',sql:this.sql,args:this.args,db:this.dbfile});return {results:r.rows,success:true,meta:{changes:r.changes}}}
 async run(){const r=py({op:'execute',sql:this.sql,args:this.args,db:this.dbfile});return {success:true,meta:{changes:r.changes,last_row_id:r.lastRowId}}}
}
function makeDB(dbfile=DBFILE){return {prepare(sql){return new Statement(sql,[],dbfile)},async batch(stmts){return py({op:'batch',db:dbfile,statements:stmts.map(s=>({sql:s.sql,args:s.args}))}).map(r=>({success:true,meta:{changes:r.changes,last_row_id:r.lastRowId}}))}}}
const DB=makeDB();
const APP_DATA_KEY=randomBytes(32).toString('base64');
const env={DB,ALLOWED_ORIGIN:'https://aroeira-test.invalid',APP_DATA_KEY,AUDIT_HMAC_KEY:randomBytes(32).toString('base64'),RATE_LIMIT_PEPPER:randomBytes(32).toString('base64'),AUTH_BOOTSTRAP_SECRET:'synthetic-bootstrap-secret-only'};
const base='https://aroeira-test.invalid';
async function call(path,{method='GET',token,body,headers={}}={}){
 const h=new Headers(headers);h.set('Origin',env.ALLOWED_ORIGIN);if(token)h.set('Authorization',`Bearer ${token}`);if(body!==undefined)h.set('Content-Type','application/json');
 const req=new Request(base+path,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)});
 return worker.fetch(req,env);
}
async function json(res){const text=await res.text();try{return JSON.parse(text)}catch{return {text}}}
const report={tests:[]};
// Production cutover must reuse the existing administrator's verified password
// once, then persist only the new PBKDF2 verifier (no password bootstrap secret).
const LEGACY_DBFILE='/tmp/aroeira-relational-legacy-bootstrap.sqlite';await rm(LEGACY_DBFILE,{force:true});py({op:'init',schema,db:LEGACY_DBFILE});
const legacyDB=makeDB(LEGACY_DBFILE),legacyPassword='synthetic-existing-admin-password-2026',legacySalt=Buffer.from(randomBytes(16)).toString('base64url');
const legacyHash=createHash('sha256').update(`${legacySalt}:${legacyPassword}`).digest('hex');
const legacyEnv={...env,DB:legacyDB,AUTH_BOOTSTRAP_SECRET:undefined,LEGACY_ADMIN_USERNAME:'Admin',LEGACY_ADMIN_SALT:legacySalt,LEGACY_ADMIN_HASH:legacyHash};
const legacyFetch=globalThis.fetch;let legacyAuth;
globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts),h=new Headers(req.headers);h.set('Origin',legacyEnv.ALLOWED_ORIGIN);return worker.fetch(new Request(req,{headers:h}),legacyEnv)};
try{legacyAuth=await loginWithPassword(base,'Admin',legacyPassword)}finally{globalThis.fetch=legacyFetch}
assert.ok(legacyAuth.token);const upgraded=await legacyDB.prepare('SELECT password_algorithm,password_iterations,password_salt,password_hash FROM admins WHERE username=?1').bind('Admin').first();
assert.equal(upgraded.password_algorithm,'PBKDF2-SHA256');assert.equal(Number(upgraded.password_iterations),600000);assert.notEqual(upgraded.password_hash,legacyHash);assert.equal((await legacyDB.prepare('SELECT admin_id FROM admin_bootstrap_state WHERE id=1').first()).admin_id!==null,true);
report.tests.push('one-time existing-admin login migration upgrades legacy verifier to salted PBKDF2 and closes bootstrap without storing plaintext');
await assert.rejects(()=>bootstrapOwner(base,'too-short-owner','short',env.AUTH_BOOTSTRAP_SECRET),/16 caracteres/);report.tests.push('initial owner bootstrap rejects passwords shorter than 16 characters before network transmission');
const salt=randomBytes(16);const password='synthetic-local-passphrase-long-enough-2026';
const verifier=await (await import('./auth-client.js')).derivePasswordVerifier(password,salt);
const boot=await call('/api/auth/bootstrap',{method:'POST',headers:{'X-Bootstrap-Secret':env.AUTH_BOOTSTRAP_SECRET},body:{username:'owner',salt:Buffer.from(salt).toString('base64'),passwordVerifier:Buffer.from(verifier).toString('base64'),iterations:600000}});
assert.equal(boot.status,201);
const repeatedBootstrap=await call('/api/auth/bootstrap',{method:'POST',headers:{'X-Bootstrap-Secret':env.AUTH_BOOTSTRAP_SECRET},body:{username:'other-owner',salt:Buffer.from(salt).toString('base64'),passwordVerifier:Buffer.from(verifier).toString('base64'),iterations:600000}});
assert.equal(repeatedBootstrap.status,409);report.tests.push('one-time owner bootstrap rejects repeats');
assert.equal((await call('/api/students')).status,401);report.tests.push('private routes reject unauthenticated reads');
const originalFetch=globalThis.fetch;
globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts);const h=new Headers(req.headers);h.set('Origin',env.ALLOWED_ORIGIN);const res=await worker.fetch(new Request(req,{headers:h}),env);if(res.status>=400)console.error('local auth/api response',new URL(String(url)).pathname,res.status,await res.text());return res};
let auth;
try{auth=await loginWithPassword(base,'owner',password)}finally{globalThis.fetch=originalFetch}
assert.ok(auth.token);assert.equal((await call('/api/me',{token:auth.token})).status,200);report.tests.push('PBKDF2 password verification over HTTPS and session');
const beforeFreeze=Number((await DB.prepare('SELECT COUNT(*) AS n FROM students').first()).n);env.WRITES_PAUSED='true';
assert.equal((await call('/api/students',{method:'POST',token:auth.token,body:{data:{name:'FREEZE-MUST-NOT-PERSIST'}}})).status,503);
assert.equal(Number((await DB.prepare('SELECT COUNT(*) AS n FROM students').first()).n),beforeFreeze);
assert.equal((await call('/api/me',{token:auth.token})).status,200);assert.notEqual((await call('/api/migrations/import',{method:'POST',token:auth.token,body:{}})).status,503);env.WRITES_PAUSED='false';report.tests.push('server-side migration write freeze blocks domain mutations while allowing the authenticated one-time import route');
assert.equal((await call('/api/auth/challenge',{method:'POST',body:{username:'owner'}})).status,404);report.tests.push('legacy challenge endpoint disabled; no HMAC transcript available');
async function encryptedBundle(payload,digest){const k=await crypto.subtle.importKey('raw',Buffer.from(APP_DATA_KEY,'base64'),{name:'AES-GCM'},false,['encrypt']);const iv=randomBytes(12),aad=new TextEncoder().encode(`AroeiraRelationalMigration:v1:${digest}`),plain=new TextEncoder().encode(JSON.stringify(payload)),cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},k,plain);return{format:'aroeira-relational-migration-bundle',version:1,algorithm:'AES-256-GCM',source_digest:digest,iv:Buffer.from(iv).toString('base64'),ciphertext:Buffer.from(cipher).toString('base64')}}
const migratedStudent='40000000-0000-4000-8000-000000000001',migratedPlan='40000000-0000-4000-8000-000000000002',migratedMembership='40000000-0000-4000-8000-000000000003',migratedPayment='40000000-0000-4000-8000-000000000004',migratedAssessment='40000000-0000-4000-8000-000000000005';
const importNormalized={students:[{id:migratedStudent,legacy_id:'synthetic-legacy-1',lifecycle_status:'active',private_data:{name:'Imported Synthetic Secret',phone:'0000000000'}}],plans:[{id:migratedPlan,legacy_name_key:'mensal|1234',name:'Plano legado sintético',amount_cents:1234,billing_period:'month',period_count:1,active:1}],memberships:[{id:migratedMembership,student_id:migratedStudent,plan_id:migratedPlan,plan_name_snapshot:'Plano legado sintético',price_cents_snapshot:1234,billing_period_snapshot:'month',starts_on:null,ends_on:null,next_due_on:'2026-12-15',status:'active',legacy_id:'membership:synthetic-1'}],payments:[{id:migratedPayment,legacy_id:'synthetic-legacy-1:0',idempotency_key:'legacy-synthetic-import-0001',student_id:migratedStudent,membership_id:migratedMembership,amount_cents:1234,received_at:'2026-11-15',method:'legacy_unknown',status:'received'}],assessments:[{id:migratedAssessment,student_id:migratedStudent,assessed_on:'2026-11-01',measurements:{weightKg:70},legacy_id:'synthetic-assessment-1'}],archive:[{entity_type:'legacy_root',legacy_entity_id:null,source_path:'root/history',payload:[{old:'synthetic'}]}],findings:[{severity:'review',code:'SYNTHETIC_REVIEW',source_path:'students/synthetic-legacy-1'}],summary:{source_students:1,plans:1,memberships:1,valid_payments:1,valid_payment_cents:1234,assessments:1,blocking_findings:0}};
const importPayload={source_format:'aroeira-gfitness-encrypted-backup',source_revision:'test-revision',source_digest:'a'.repeat(64),normalized:importNormalized},bundle=await encryptedBundle(importPayload,'a'.repeat(64));
const importResult=await json(await call('/api/migrations/import',{method:'POST',token:auth.token,body:{bundle}}));if(!importResult.ok)console.error('synthetic import returned an error');assert.equal(importResult.ok,true);assert.equal(importResult.report.imported.students,1);assert.equal(importResult.report.valid_payment_cents,1234);
const importStored=await DB.prepare('SELECT private_data_ciphertext FROM students WHERE id=?1').bind(migratedStudent).first();assert.ok(!importStored.private_data_ciphertext.includes('Imported Synthetic Secret'));
assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM monthly_charges WHERE membership_id=?1').bind(migratedMembership).first()).n,0);
const importRepeat=await json(await call('/api/migrations/import',{method:'POST',token:auth.token,body:{bundle}}));assert.equal(importRepeat.duplicate,true);
const migrationList=await json(await call('/api/migrations',{token:auth.token}));assert.equal(migrationList.items[0].status,'committed');const reconciliation=await json(await call(`/api/migrations/${importResult.migrationRunId}/reconciliation`,{token:auth.token}));assert.equal(reconciliation.complete,true);assert.equal(reconciliation.items.find(x=>x.entityType==='payments').actualCents,1234);
const blockerPayload={...importPayload,source_digest:'b'.repeat(64),normalized:{students:[],plans:[],memberships:[],payments:[],assessments:[],archive:[],findings:[{severity:'blocking',code:'REVIEW',source_path:'source'}],summary:{source_students:0,valid_payments:0,valid_payment_cents:0,assessments:0,blocking_findings:1}}};
const blockerResult=await call('/api/migrations/import',{method:'POST',token:auth.token,body:{bundle:await encryptedBundle(blockerPayload,'b'.repeat(64))}});assert.equal(blockerResult.status,409);assert.equal((await DB.prepare("SELECT COUNT(*) AS n FROM migration_runs WHERE source_digest=?1").bind('b'.repeat(64)).first()).n,0);report.tests.push('Cloudflare D1-binding import adapter: encrypted bundle, atomic import, idempotent replay, no retroactive charges, blocking findings halt');
const created=await json(await call('/api/students',{method:'POST',token:auth.token,body:{data:{name:'SYNTHETIC-ONLY',email:'synthetic@example.invalid',phone:'+5500000000000'}}}));
assert.ok(created.id);assert.equal(created.rowVersion,1);
const cipher=await DB.prepare('SELECT private_data_ciphertext,private_data_iv FROM students WHERE id=?1').bind(created.id).first();
assert.ok(!cipher.private_data_ciphertext.includes('SYNTHETIC-ONLY'));
assert.ok(!cipher.private_data_ciphertext.includes('synthetic@example.invalid'));
assert.equal((await call(`/api/students/${created.id}`,{token:auth.token})).status,200);
const assessment=await json(await call('/api/physical-assessments',{method:'POST',token:auth.token,body:{studentId:created.id,assessedOn:'2026-12-01',measurements:{weightKg:71.5,waistCm:82},notes:'synthetic private note'}}));
const assessmentStored=await DB.prepare('SELECT measurements_ciphertext,notes_ciphertext FROM physical_assessments WHERE id=?1').bind(assessment.id).first();assert.ok(!assessmentStored.measurements_ciphertext.includes('71.5'));assert.ok(!assessmentStored.notes_ciphertext.includes('synthetic private note'));
const assessmentList=await json(await call(`/api/physical-assessments?studentId=${created.id}`,{token:auth.token}));assert.equal(assessmentList.items[0].measurements.weightKg,71.5);assert.equal(assessmentList.items[0].notes,'synthetic private note');report.tests.push('physical-assessment measurements and notes encrypted at rest and readable in authenticated history');
const key2=randomBytes(32).toString('base64');env.APP_DATA_KEYS=JSON.stringify({'1':APP_DATA_KEY,'2':key2});env.APP_DATA_KEY_V2=key2;env.APP_DATA_CURRENT_VERSION='2';
const rotationBefore=await json(await call('/api/security/key-rotation',{token:auth.token}));assert.equal(rotationBefore.currentVersion,2);assert.ok(rotationBefore.totalRemaining>=2);
const rotation=await json(await call('/api/security/key-rotation',{method:'POST',token:auth.token,body:{limit:4}}));assert.ok(rotation.totalRotated>=2);
const rotatedStudent=await DB.prepare('SELECT encryption_version FROM students WHERE id=?1').bind(created.id).first();assert.equal(rotatedStudent.encryption_version,2);
assert.equal((await call(`/api/students/${created.id}`,{token:auth.token})).status,200);
const rotationAfter=await json(await call('/api/security/key-rotation',{token:auth.token}));assert.equal(rotationAfter.totalRemaining,0);report.tests.push('versioned keyring re-encryption migrates student and assessment ciphertext, decrypts with current key, and reports no residual old ciphertext');
const activeStudents=await json(await call('/api/students?status=active',{token:auth.token}));assert.equal(activeStudents.items.length,2);assert.ok(activeStudents.items.some(x=>x.id===created.id));
assert.equal((await call('/api/students?status=bad',{token:auth.token})).status,400);
report.tests.push('individual student CRUD with encrypted PII; status-filtered list');
const patch=phone=>call(`/api/students/${created.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:2,data:{phone}}});
const concurrent=await Promise.all([patch('+5511111111111'),patch('+5522222222222')]);
assert.deepEqual(concurrent.map(x=>x.status).sort(),[200,409]);report.tests.push('optimistic concurrency: one writer wins, stale writer conflicts');
const plan=await json(await call('/api/plans',{method:'POST',token:auth.token,body:{name:'Mensal sintético',description:'Descrição de plano sintética',amountCents:6990,billingPeriod:'month',periodCount:1,validFrom:'2026-12-01',validUntil:'2027-12-31'}}));
const planCipher=await DB.prepare('SELECT description_ciphertext FROM plans WHERE id=?1').bind(plan.id).first();assert.ok(!planCipher.description_ciphertext.includes('Descrição de plano sintética'));
const planList=await json(await call('/api/plans',{token:auth.token}));assert.equal(planList.items[0].description,'Descrição de plano sintética');
const invalidPlan=await call('/api/plans',{method:'POST',token:auth.token,body:{name:'Invalid',amountCents:10,billingPeriod:'month',periodCount:0}});assert.equal(invalidPlan.status,400);
const planUpdate=await json(await call(`/api/plans/${plan.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:1,name:'Mensal sintético atualizado',description:'Descrição atualizada',amountCents:6990,billingPeriod:'month',periodCount:1,validFrom:'2026-12-01',validUntil:'2027-12-31'}}));assert.equal(planUpdate.rowVersion,2);
const membership=await json(await call('/api/memberships',{method:'POST',token:auth.token,body:{studentId:created.id,planId:plan.id,startsOn:'2026-12-01',nextDueOn:'2026-12-10'}}));
assert.equal(membership.priceCents,6990);assert.equal(membership.planNameSnapshot,'Mensal sintético atualizado');assert.equal(membership.periodCountSnapshot,1);
const charge=await json(await call('/api/charges',{method:'POST',token:auth.token,body:{membershipId:membership.id,periodKey:'2026-12',dueOn:'2026-12-10'}}));
const duplicateCharge=await json(await call('/api/charges',{method:'POST',token:auth.token,body:{membershipId:membership.id,periodKey:'2026-12',dueOn:'2026-12-10'}}));
if(duplicateCharge.duplicate!==true) console.error('charge repeat result',charge,duplicateCharge);assert.equal(duplicateCharge.duplicate,true);assert.equal(duplicateCharge.id,charge.id);
const dueChange=await json(await call(`/api/memberships/${membership.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:1,nextDueOn:'2027-01-10'}}));
assert.equal(dueChange.nextDueOn,'2027-01-10');assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM payments').first()).n,1);
const planPriceChange=await json(await call(`/api/plans/${plan.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:2,amountCents:7990}}));assert.equal(planPriceChange.rowVersion,3);assert.equal(planPriceChange.amountCents,7990);
const savedMembership=await json(await call(`/api/memberships?studentId=${created.id}`,{token:auth.token}));assert.equal(savedMembership.items[0].price_cents_snapshot,6990);assert.equal(savedMembership.items[0].plan_name_snapshot,'Mensal sintético atualizado');
const chargeAfter=await DB.prepare('SELECT amount_cents FROM monthly_charges WHERE id=?1').bind(charge.id).first();assert.equal(chargeAfter.amount_cents,6990);
const filteredCharges=await json(await call(`/api/charges?studentId=${created.id}`,{token:auth.token}));assert.equal(filteredCharges.items.length,1);assert.equal(filteredCharges.items[0].id,charge.id);
report.tests.push('plan snapshot, idempotent charge, due-date edit creates no payment; charges filter by student');
const idem='payment-e2e-key-000001';
const payBody={studentId:created.id,amountCents:6990,receivedAt:'2026-12-01T16:00:00.000Z',method:'pix',notes:'synthetic receipt memo'};
const payment=await json(await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:payBody}));
const repeated=await json(await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:payBody}));
assert.ok(payment.id);assert.equal(repeated.duplicate,true);assert.equal(repeated.id,payment.id);
assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM payments').first()).n,2);
const filteredPayments=await json(await call(`/api/payments?studentId=${created.id}`,{token:auth.token}));assert.equal(filteredPayments.items.length,1);assert.equal(filteredPayments.items[0].id,payment.id);assert.equal(filteredPayments.items[0].notes,'synthetic receipt memo');
const paymentWithChangedBody=await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:{...payBody,amountCents:8000}});
assert.equal(paymentWithChangedBody.status,409);report.tests.push('payment idempotency, duplicate prevention and key-reuse conflict');
const dashboard=await json(await call('/api/dashboard/summary?asOf=2026-12-01',{token:auth.token}));assert.equal(dashboard.received.monthCents,6990);assert.equal(dashboard.overdue.count,0);assert.equal(dashboard.outstanding.open.balanceCents,6990);assert.match(dashboard.note,/No charge is inferred/);assert.equal((await call('/api/dashboard/summary?asOf=bad',{token:auth.token})).status,400);report.tests.push('dashboard distinguishes explicitly recorded charges from overdue and reports net receipts');
const allocation=await json(await call(`/api/payments/${payment.id}/allocations`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'allocation-e2e-key-00001'},body:{chargeId:charge.id,amountCents:6990}}));
assert.ok(allocation.id);assert.equal((await DB.prepare('SELECT calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(charge.id).first()).calculated_status,'paid');const allocationList=await json(await call(`/api/payments/${payment.id}/allocations`,{token:auth.token}));assert.equal(allocationList.items[0].id,allocation.id);assert.equal(allocationList.items[0].remainingCents,6990);
const unallocatedReversal=await call(`/api/payments/${payment.id}/reversals`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'reversal-unallocated-e2e-01'},body:{amountCents:2000,reason:'synthetic missing allocation'}});assert.equal(unallocatedReversal.status,409);
const reverse=await json(await call(`/api/payments/${payment.id}/reversals`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'reversal-e2e-key-000001'},body:{amountCents:2000,reason:'synthetic test',allocations:[{allocationId:allocation.id,amountCents:2000}]}}));
assert.ok(reverse.id);
const chargeBalance=await DB.prepare('SELECT allocated_cents,balance_cents,calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(charge.id).first();
assert.equal(chargeBalance.allocated_cents,4990);assert.equal(chargeBalance.balance_cents,2000);assert.equal(chargeBalance.calculated_status,'partial');const reversalDetails=await json(await call(`/api/payments/${payment.id}/allocations`,{token:auth.token}));assert.equal(reversalDetails.reversals[0].reason,'synthetic test');
const receiptBody={studentId:created.id,chargeId:charge.id,amountCents:2000,receivedAt:'2026-12-02T16:00:00.000Z',method:'pix'};
const receipt=await json(await call('/api/receipts',{method:'POST',token:auth.token,headers:{'Idempotency-Key':'receipt-replacement-e2e-01'},body:receiptBody}));
const receiptRepeat=await json(await call('/api/receipts',{method:'POST',token:auth.token,headers:{'Idempotency-Key':'receipt-replacement-e2e-01'},body:receiptBody}));
assert.ok(receipt.id);assert.equal(receiptRepeat.duplicate,true);assert.equal(receiptRepeat.id,receipt.id);
const wrongReceipt=await call('/api/receipts',{method:'POST',token:auth.token,headers:{'Idempotency-Key':'receipt-replacement-e2e-01'},body:{...receiptBody,amountCents:2001}});assert.equal(wrongReceipt.status,409);
assert.equal((await DB.prepare('SELECT calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(charge.id).first()).calculated_status,'paid');
const payList=await json(await call('/api/payments',{token:auth.token}));const originalPayment=payList.items.find(x=>x.id===payment.id);assert.equal(originalPayment.status,'partially_refunded');assert.equal(originalPayment.net_received_cents,4990);
report.tests.push('atomic receipt persists payment+allocation+audit; duplicate and key reuse handled; partial reversal reopens charge without changing original');
const secondCharge=await json(await call('/api/charges',{method:'POST',token:auth.token,body:{membershipId:membership.id,periodKey:'2027-01',dueOn:'2027-01-10'}}));
const rollbackCountBefore=(await DB.prepare('SELECT COUNT(*) AS n FROM audit_log').first()).n;
const invalidAllocation=await call(`/api/payments/${payment.id}/allocations`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'allocation-invalid-e2e-01'},body:{chargeId:secondCharge.id,amountCents:1}});
if(invalidAllocation.status!==409)console.error('allocation rejection db diagnostic',globalThis.__lastDbError);assert.equal(invalidAllocation.status,409);
assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM audit_log').first()).n,rollbackCountBefore);
report.tests.push('over-allocation rejected as conflict with no audit side effect');
const raceCharge=await json(await call('/api/charges',{method:'POST',token:auth.token,body:{membershipId:membership.id,periodKey:'2027-02',dueOn:'2027-02-10'}}));
const raceRequests=await Promise.all(['receipt-race-key-0000001','receipt-race-key-0000002'].map(k=>call('/api/receipts',{method:'POST',token:auth.token,headers:{'Idempotency-Key':k},body:{studentId:created.id,chargeId:raceCharge.id,amountCents:5000,receivedAt:'2027-02-01T12:00:00.000Z',method:'cash'}})));
assert.deepEqual(raceRequests.map(x=>x.status).sort(),[201,409]);assert.equal((await DB.prepare('SELECT calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(raceCharge.id).first()).calculated_status,'partial');report.tests.push('concurrent receipts for one charge serialize atomically; over-allocation returns conflict without partial writes');
const renewalPlan=await json(await call('/api/plans',{method:'POST',token:auth.token,body:{name:'Renewal synthetic',amountCents:8800,billingPeriod:'month',periodCount:1}}));const renewal=await json(await call(`/api/memberships/${membership.id}/renew`,{method:'POST',token:auth.token,body:{rowVersion:2,planId:renewalPlan.id,startsOn:'2027-03-01',nextDueOn:'2027-03-10'}}));assert.equal(renewal.priceCents,8800);assert.equal(renewal.replacedMembershipId,membership.id);const oldMembership=await DB.prepare('SELECT status,price_cents_snapshot FROM memberships WHERE id=?1').bind(membership.id).first();assert.equal(oldMembership.status,'ended');assert.equal(oldMembership.price_cents_snapshot,6990);report.tests.push('plan renewal creates new immutable price snapshot and ends prior membership without repricing it');
const managerSalt=randomBytes(16),managerPassword='synthetic-manager-password-for-test',managerVerifier=await derivePasswordVerifier(managerPassword,managerSalt);
const manager=await json(await call('/api/admins',{method:'POST',token:auth.token,body:{username:'manager-test',role:'manager',salt:Buffer.from(managerSalt).toString('base64'),passwordVerifier:Buffer.from(managerVerifier).toString('base64'),iterations:600000}}));assert.equal(manager.role,'manager');assert.equal(manager.active,true);
let managerAuth;globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts);const h=new Headers(req.headers);h.set('Origin',env.ALLOWED_ORIGIN);return worker.fetch(new Request(req,{headers:h}),env)};try{managerAuth=await loginWithPassword(base,'manager-test',managerPassword)}finally{globalThis.fetch=originalFetch}
assert.equal((await call('/api/admins',{token:managerAuth.token})).status,403);assert.equal((await call('/api/settings',{token:managerAuth.token})).status,403);
const settingSaved=await json(await call('/api/settings',{method:'PUT',token:auth.token,body:{key:'business.hours',rowVersion:0,value:{weekdays:'06:00-20:00'}}}));assert.equal(settingSaved.rowVersion,1);const settingRead=await json(await call('/api/settings',{token:auth.token}));assert.equal(settingRead.items.find(x=>x.key==='business.hours').value.weekdays,'06:00-20:00');report.tests.push('owner-only encrypted settings read/write and optimistic versioning');
const managerSessions=await json(await call(`/api/admins/${manager.id}/sessions`,{token:auth.token}));assert.ok(managerSessions.items.some(x=>x.active));
const ownerList=await json(await call('/api/admins',{token:auth.token}));const ownerRow=ownerList.items.find(x=>x.id===auth.user.id);assert.equal((await call(`/api/admins/${auth.user.id}`,{method:'PATCH',token:auth.token,body:{expectedUpdatedAt:ownerRow.updated_at,role:'manager'}})).status,409);
const managerRow=ownerList.items.find(x=>x.id===manager.id),resetSalt=randomBytes(16),resetPassword='synthetic-reset-manager-password',resetVerifier=await derivePasswordVerifier(resetPassword,resetSalt);
const passwordReset=await json(await call(`/api/admins/${manager.id}`,{method:'PATCH',token:auth.token,body:{expectedUpdatedAt:managerRow.updated_at,salt:Buffer.from(resetSalt).toString('base64'),passwordVerifier:Buffer.from(resetVerifier).toString('base64'),iterations:600000}}));assert.equal(passwordReset.sessionsRevoked,true);assert.equal((await call('/api/me',{token:managerAuth.token})).status,401);
globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts);const h=new Headers(req.headers);h.set('Origin',env.ALLOWED_ORIGIN);return worker.fetch(new Request(req,{headers:h}),env)};try{managerAuth=await loginWithPassword(base,'manager-test',resetPassword)}finally{globalThis.fetch=originalFetch}
const disabled=await json(await call(`/api/admins/${manager.id}`,{method:'PATCH',token:auth.token,body:{expectedUpdatedAt:passwordReset.updatedAt,active:false}}));assert.equal(disabled.active,false);assert.equal(disabled.sessionsRevoked,true);assert.equal((await call('/api/me',{token:managerAuth.token})).status,401);
const preflight=await call('/api/admins',{method:'OPTIONS',headers:{Origin:env.ALLOWED_ORIGIN}});assert.match(preflight.headers.get('Access-Control-Allow-Methods'),/DELETE/);report.tests.push('owner-only administrator lifecycle, last-owner protection, optimistic update, session listing and revocation');
await DB.prepare("UPDATE admin_sessions SET last_seen_at=?1 WHERE token_hash=?2").bind(new Date(Date.now()-31*60_000).toISOString(),Buffer.from(await crypto.subtle.digest('SHA-256',Buffer.from(auth.token))).toString('base64url')).run();
assert.equal((await call('/api/me',{token:auth.token})).status,401);report.tests.push('idle sessions expire after 30 minutes');
let renewed;
globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts);const h=new Headers(req.headers);h.set('Origin',env.ALLOWED_ORIGIN);return worker.fetch(new Request(req,{headers:h}),env)};
try{renewed=await loginWithPassword(base,'owner',password)}finally{globalThis.fetch=originalFetch}
const after=await call('/api/auth/logout',{method:'POST',token:renewed.token});assert.equal(after.status,200);assert.equal((await call('/api/me',{token:renewed.token})).status,401);report.tests.push('logout revokes session');
const rateSalt=Buffer.from(randomBytes(16)).toString('base64'),rateVerifier=Buffer.from(randomBytes(32)).toString('base64');
for(let i=1;i<=8;i++){const limited=await call('/api/auth/login',{method:'POST',headers:{'CF-Connecting-IP':`203.0.113.${i}`},body:{username:'account-rate-limit-synthetic',salt:rateSalt,passwordVerifier:rateVerifier,iterations:600000,password:'incorrect'}});assert.equal(limited.status,401);}
assert.equal((await call('/api/auth/login',{method:'POST',headers:{'CF-Connecting-IP':'203.0.113.9'},body:{username:'account-rate-limit-synthetic',salt:rateSalt,passwordVerifier:rateVerifier,iterations:600000,password:'incorrect'}})).status,429);report.tests.push('HTTPS PBKDF2-verifier login enforces per-account failed-login limits across distinct client IPs');
for(let i=0;i<8;i++){const limited=await call('/api/auth/login',{method:'POST',headers:{'CF-Connecting-IP':'198.51.100.250'},body:{username:`ip-rate-limit-synthetic-${i}`,salt:rateSalt,passwordVerifier:rateVerifier,iterations:600000,password:'incorrect'}});assert.equal(limited.status,401);}
assert.equal((await call('/api/auth/login',{method:'POST',headers:{'CF-Connecting-IP':'198.51.100.250'},body:{username:'ip-rate-limit-synthetic-final',salt:rateSalt,passwordVerifier:rateVerifier,iterations:600000,password:'incorrect'}})).status,429);report.tests.push('HTTPS PBKDF2-verifier login also rate-limits repeated failed logins by client IP');
console.log(JSON.stringify({ok:true,testCount:report.tests.length,tests:report.tests},null,2));
await rm(DBFILE,{force:true});
