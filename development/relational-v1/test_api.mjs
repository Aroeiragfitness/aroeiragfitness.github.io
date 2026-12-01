import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFile, rm } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import worker from './worker.js';
import { bootstrapOwner, loginWithChallenge, derivePasswordVerifier } from './auth-client.js';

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
 const r=spawnSync('python3',[bridge],{input:JSON.stringify({...payload,db:DBFILE}),encoding:'utf8'});
 let value; try{value=JSON.parse(r.stdout)}catch{throw new Error(`SQLite bridge failed: ${r.stderr} ${r.stdout}`)}
 if(r.status!==0||!value.ok){globalThis.__lastDbError=value.error||r.stderr;throw new Error(value.error||r.stderr||'sqlite bridge error')}
 return value.result;
}
py({op:'init',schema});
class Statement{
 constructor(sql,args=[]){this.sql=sql;this.args=args}
 bind(...args){return new Statement(this.sql,args)}
 async first(){return py({op:'execute',sql:this.sql,args:this.args}).rows[0]||null}
 async all(){const r=py({op:'execute',sql:this.sql,args:this.args});return {results:r.rows,success:true,meta:{changes:r.changes}}}
 async run(){const r=py({op:'execute',sql:this.sql,args:this.args});return {success:true,meta:{changes:r.changes,last_row_id:r.lastRowId}}}
}
const DB={prepare(sql){return new Statement(sql)},async batch(stmts){return py({op:'batch',statements:stmts.map(s=>({sql:s.sql,args:s.args}))}).map(r=>({success:true,meta:{changes:r.changes,last_row_id:r.lastRowId}}))}};
const APP_DATA_KEY=randomBytes(32).toString('base64');
const env={DB,ALLOWED_ORIGIN:'https://aroeira-test.invalid',APP_DATA_KEY,RATE_LIMIT_PEPPER:randomBytes(32).toString('base64'),AUTH_BOOTSTRAP_SECRET:'synthetic-bootstrap-secret-only'};
const base='https://aroeira-test.invalid';
async function call(path,{method='GET',token,body,headers={}}={}){
 const h=new Headers(headers);h.set('Origin',env.ALLOWED_ORIGIN);if(token)h.set('Authorization',`Bearer ${token}`);if(body!==undefined)h.set('Content-Type','application/json');
 const req=new Request(base+path,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)});
 return worker.fetch(req,env);
}
async function json(res){const text=await res.text();try{return JSON.parse(text)}catch{return {text}}}
const report={tests:[]};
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
try{auth=await loginWithChallenge(base,'owner',password)}finally{globalThis.fetch=originalFetch}
assert.ok(auth.token);assert.equal((await call('/api/me',{token:auth.token})).status,200);report.tests.push('challenge/HMAC auth and session');
const created=await json(await call('/api/students',{method:'POST',token:auth.token,body:{data:{name:'SYNTHETIC-ONLY',email:'synthetic@example.invalid',phone:'+5500000000000'}}}));
assert.ok(created.id);assert.equal(created.rowVersion,1);
const cipher=await DB.prepare('SELECT private_data_ciphertext,private_data_iv FROM students WHERE id=?1').bind(created.id).first();
assert.ok(!cipher.private_data_ciphertext.includes('SYNTHETIC-ONLY'));
assert.ok(!cipher.private_data_ciphertext.includes('synthetic@example.invalid'));
assert.equal((await call(`/api/students/${created.id}`,{token:auth.token})).status,200);
const assessment=await json(await call('/api/physical-assessments',{method:'POST',token:auth.token,body:{studentId:created.id,assessedOn:'2026-12-01',measurements:{weightKg:71.5,waistCm:82},notes:'synthetic private note'}}));
const assessmentStored=await DB.prepare('SELECT measurements_ciphertext,notes_ciphertext FROM physical_assessments WHERE id=?1').bind(assessment.id).first();assert.ok(!assessmentStored.measurements_ciphertext.includes('71.5'));assert.ok(!assessmentStored.notes_ciphertext.includes('synthetic private note'));
const assessmentList=await json(await call(`/api/physical-assessments?studentId=${created.id}`,{token:auth.token}));assert.equal(assessmentList.items[0].measurements.weightKg,71.5);assert.equal(assessmentList.items[0].notes,'synthetic private note');report.tests.push('physical-assessment measurements and notes encrypted at rest and readable in authenticated history');
const activeStudents=await json(await call('/api/students?status=active',{token:auth.token}));assert.equal(activeStudents.items.length,1);assert.equal(activeStudents.items[0].id,created.id);
assert.equal((await call('/api/students?status=bad',{token:auth.token})).status,400);
report.tests.push('individual student CRUD with encrypted PII; status-filtered list');
const patch=phone=>call(`/api/students/${created.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:1,data:{phone}}});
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
assert.equal(dueChange.nextDueOn,'2027-01-10');assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM payments').first()).n,0);
const planPriceChange=await json(await call(`/api/plans/${plan.id}`,{method:'PATCH',token:auth.token,body:{rowVersion:2,amountCents:7990}}));assert.equal(planPriceChange.rowVersion,3);assert.equal(planPriceChange.amountCents,7990);
const savedMembership=await json(await call(`/api/memberships?studentId=${created.id}`,{token:auth.token}));assert.equal(savedMembership.items[0].price_cents_snapshot,6990);assert.equal(savedMembership.items[0].plan_name_snapshot,'Mensal sintético atualizado');
const chargeAfter=await DB.prepare('SELECT amount_cents FROM monthly_charges WHERE id=?1').bind(charge.id).first();assert.equal(chargeAfter.amount_cents,6990);
const filteredCharges=await json(await call(`/api/charges?studentId=${created.id}`,{token:auth.token}));assert.equal(filteredCharges.items.length,1);assert.equal(filteredCharges.items[0].id,charge.id);
report.tests.push('plan snapshot, idempotent charge, due-date edit creates no payment; charges filter by student');
const idem='payment-e2e-key-000001';
const payBody={studentId:created.id,amountCents:6990,receivedAt:'2026-12-01T16:00:00.000Z',method:'pix'};
const payment=await json(await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:payBody}));
const repeated=await json(await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:payBody}));
assert.ok(payment.id);assert.equal(repeated.duplicate,true);assert.equal(repeated.id,payment.id);
assert.equal((await DB.prepare('SELECT COUNT(*) AS n FROM payments').first()).n,1);
const filteredPayments=await json(await call(`/api/payments?studentId=${created.id}`,{token:auth.token}));assert.equal(filteredPayments.items.length,1);assert.equal(filteredPayments.items[0].id,payment.id);
const paymentWithChangedBody=await call('/api/payments',{method:'POST',token:auth.token,headers:{'Idempotency-Key':idem},body:{...payBody,amountCents:8000}});
assert.equal(paymentWithChangedBody.status,409);report.tests.push('payment idempotency, duplicate prevention and key-reuse conflict');
const dashboard=await json(await call('/api/dashboard/summary?asOf=2026-12-01',{token:auth.token}));assert.equal(dashboard.received.monthCents,6990);assert.equal(dashboard.overdue.count,0);assert.equal(dashboard.outstanding.open.balanceCents,6990);assert.match(dashboard.note,/No charge is inferred/);assert.equal((await call('/api/dashboard/summary?asOf=bad',{token:auth.token})).status,400);report.tests.push('dashboard distinguishes explicitly recorded charges from overdue and reports net receipts');
const allocation=await json(await call(`/api/payments/${payment.id}/allocations`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'allocation-e2e-key-00001'},body:{chargeId:charge.id,amountCents:6990}}));
assert.ok(allocation.id);assert.equal((await DB.prepare('SELECT calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(charge.id).first()).calculated_status,'paid');
const reverse=await json(await call(`/api/payments/${payment.id}/reversals`,{method:'POST',token:auth.token,headers:{'Idempotency-Key':'reversal-e2e-key-000001'},body:{amountCents:2000,reason:'synthetic test',allocations:[{allocationId:allocation.id,amountCents:2000}]}}));
assert.ok(reverse.id);
const chargeBalance=await DB.prepare('SELECT allocated_cents,balance_cents,calculated_status FROM v_monthly_charge_balance WHERE id=?1').bind(charge.id).first();
assert.equal(chargeBalance.allocated_cents,4990);assert.equal(chargeBalance.balance_cents,2000);assert.equal(chargeBalance.calculated_status,'partial');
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
await DB.prepare("UPDATE admin_sessions SET last_seen_at=?1 WHERE token_hash=?2").bind(new Date(Date.now()-31*60_000).toISOString(),Buffer.from(await crypto.subtle.digest('SHA-256',Buffer.from(auth.token))).toString('base64url')).run();
assert.equal((await call('/api/me',{token:auth.token})).status,401);report.tests.push('idle sessions expire after 30 minutes');
let renewed;
globalThis.fetch=async(url,opts={})=>{const req=new Request(String(url),opts);const h=new Headers(req.headers);h.set('Origin',env.ALLOWED_ORIGIN);return worker.fetch(new Request(req,{headers:h}),env)};
try{renewed=await loginWithChallenge(base,'owner',password)}finally{globalThis.fetch=originalFetch}
const after=await call('/api/auth/logout',{method:'POST',token:renewed.token});assert.equal(after.status,200);assert.equal((await call('/api/me',{token:renewed.token})).status,401);report.tests.push('logout revokes session');
console.log(JSON.stringify({ok:true,testCount:report.tests.length,tests:report.tests},null,2));
await rm(DBFILE,{force:true});
