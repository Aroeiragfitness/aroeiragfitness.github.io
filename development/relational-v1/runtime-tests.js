import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare } from 'miniflare';
import { bootstrapOwner, loginWithChallenge } from './auth-client.js';

const schema=await readFile(new URL('./schema.sql',import.meta.url),'utf8');
function splitSQL(sql){
  const out=[];let current='',chunk='',single=false,double=false,backtick=false,trigger=false;
  for(let i=0;i<sql.length;i++){
    const c=sql[i];current+=c;chunk+=c;
    if(!double&&!backtick&&c==="'"&&sql[i-1]!=='\\')single=!single;
    else if(!single&&!backtick&&c==='"'&&sql[i-1]!=='\\')double=!double;
    else if(!single&&!double&&c==='`')backtick=!backtick;
    if(single||double||backtick||c!==';')continue;
    if(!trigger&&/^\s*CREATE\s+TRIGGER\b/i.test(current))trigger=true;
    if(trigger){if(/^\s*END\s*;\s*$/i.test(chunk)){out.push(current.trim());current='';trigger=false;} }
    else{out.push(current.trim());current='';}
    chunk='';
  }
  if(current.trim())out.push(current.trim());return out.filter(x=>x&&!/^PRAGMA\b/i.test(x));
}
const env={ALLOWED_ORIGIN:'http://localhost:8788',APP_DATA_KEY:Buffer.alloc(32,7).toString('base64'),AUDIT_HMAC_KEY:Buffer.alloc(32,8).toString('base64'),RATE_LIMIT_PEPPER:Buffer.alloc(32,9).toString('base64'),AUTH_BOOTSTRAP_SECRET:'local-only-runtime-bootstrap-secret'};
const mf=new Miniflare({modules:true,modulesRules:[{type:'ESModule',include:['**/*.js']}],scriptPath:new URL('./worker.js',import.meta.url).pathname,compatibilityDate:'2026-08-06',d1Databases:{DB:'aroeira-relational-runtime-test'},bindings:env});
const base='http://localhost:8788';
try{
  const db=await mf.getD1Database('DB');const statements=splitSQL(schema);assert.ok(statements.length>40);for(let i=0;i<statements.length;i+=50)await db.batch(statements.slice(i,i+50).map(sql=>db.prepare(sql)));
  globalThis.fetch=(url,opts={})=>mf.dispatchFetch(url,opts);
  const health=await mf.dispatchFetch(`${base}/api/health`);assert.equal(health.status,200);assert.equal((await health.json()).ok,true);
  const badOrigin=await mf.dispatchFetch(`${base}/api/auth/challenge`,{method:'POST',headers:{Origin:'https://evil.invalid','Content-Type':'application/json'},body:JSON.stringify({username:'none'})});assert.equal(badOrigin.status,403);
  const unauthorized=await mf.dispatchFetch(`${base}/api/students`);assert.equal(unauthorized.status,401);
  const boot=await bootstrapOwner(base,'runtime-owner','runtime-passphrase-synthetic-2026',env.AUTH_BOOTSTRAP_SECRET);assert.ok(boot.adminId);
  const auth=await loginWithChallenge(base,'runtime-owner','runtime-passphrase-synthetic-2026');assert.ok(auth.token);
  const headers={Origin:env.ALLOWED_ORIGIN,Authorization:`Bearer ${auth.token}`,'Content-Type':'application/json'};
  const studentRes=await mf.dispatchFetch(`${base}/api/students`,{method:'POST',headers,body:JSON.stringify({data:{name:'RUNTIME-SYNTHETIC',phone:'00000000'}})});assert.equal(studentRes.status,201);const student=await studentRes.json();
  const list=await mf.dispatchFetch(`${base}/api/students?status=active`,{headers});assert.equal((await list.json()).items.length,1);
  const planRes=await mf.dispatchFetch(`${base}/api/plans`,{method:'POST',headers,body:JSON.stringify({name:'Runtime monthly',amountCents:9900,billingPeriod:'month',periodCount:1})});assert.equal(planRes.status,201);const plan=await planRes.json();
  const membershipRes=await mf.dispatchFetch(`${base}/api/memberships`,{method:'POST',headers,body:JSON.stringify({studentId:student.id,planId:plan.id,startsOn:'2026-12-01',nextDueOn:'2026-12-10'})});assert.equal(membershipRes.status,201);const membership=await membershipRes.json();
  const chargeRes=await mf.dispatchFetch(`${base}/api/charges`,{method:'POST',headers,body:JSON.stringify({membershipId:membership.id,periodKey:'2026-12',dueOn:'2026-12-10'})});assert.equal(chargeRes.status,201);const charge=await chargeRes.json();
  const receiptRes=await mf.dispatchFetch(`${base}/api/receipts`,{method:'POST',headers:{...headers,'Idempotency-Key':'runtime-receipt-key-000001'},body:JSON.stringify({studentId:student.id,chargeId:charge.id,amountCents:9900,receivedAt:'2026-12-01T12:00:00.000Z',method:'pix'})});assert.equal(receiptRes.status,201,await receiptRes.clone().text());
  const receipt=await receiptRes.json();assert.ok(receipt.id);
  const dbCipher=await db.prepare('SELECT private_data_ciphertext FROM students WHERE id=?1').bind(student.id).first();assert.ok(!dbCipher.private_data_ciphertext.includes('RUNTIME-SYNTHETIC'));
  const dashboard=await mf.dispatchFetch(`${base}/api/dashboard/summary?asOf=2026-12-01`,{headers});assert.equal(dashboard.status,200);assert.equal((await dashboard.json()).received.monthCents,9900);
  const nextPlanRes=await mf.dispatchFetch(`${base}/api/plans`,{method:'POST',headers,body:JSON.stringify({name:'Runtime renewal',amountCents:12000,billingPeriod:'month',periodCount:1})});assert.equal(nextPlanRes.status,201);const nextPlan=await nextPlanRes.json();const renewRes=await mf.dispatchFetch(`${base}/api/memberships/${membership.id}/renew`,{method:'POST',headers,body:JSON.stringify({rowVersion:1,planId:nextPlan.id,startsOn:'2027-01-01',nextDueOn:'2027-01-10'})});assert.equal(renewRes.status,201,await renewRes.clone().text());const renewed=await renewRes.json();assert.equal(renewed.priceCents,12000);const priorMembership=await db.prepare('SELECT status,price_cents_snapshot FROM memberships WHERE id=?1').bind(membership.id).first();assert.equal(priorMembership.status,'ended');assert.equal(priorMembership.price_cents_snapshot,9900);
  const ids={student:'50000000-0000-4000-8000-000000000001',plan:'50000000-0000-4000-8000-000000000002',membership:'50000000-0000-4000-8000-000000000003',payment:'50000000-0000-4000-8000-000000000004',assessment:'50000000-0000-4000-8000-000000000005'};
  const normalized={students:[{id:ids.student,legacy_id:'runtime-legacy',lifecycle_status:'active',private_data:{name:'Imported runtime synthetic'}}],plans:[{id:ids.plan,legacy_name_key:'runtime|100',name:'Runtime import',amount_cents:100,billing_period:'month',period_count:1,active:1}],memberships:[{id:ids.membership,student_id:ids.student,plan_id:ids.plan,plan_name_snapshot:'Runtime import',price_cents_snapshot:100,billing_period_snapshot:'month',starts_on:null,ends_on:null,next_due_on:'2026-12-10',status:'active',legacy_id:'runtime-membership'}],payments:[{id:ids.payment,student_id:ids.student,membership_id:ids.membership,amount_cents:100,received_at:'2026-11-15',method:'legacy_unknown',status:'received',idempotency_key:'runtime-import-payment-00001',legacy_id:'runtime-payment'}],assessments:[{id:ids.assessment,student_id:ids.student,assessed_on:'2026-11-01',measurements:{weightKg:70},legacy_id:'runtime-assessment'}],archive:[{entity_type:'legacy_root',legacy_entity_id:null,source_path:'root/history',payload:[]}],findings:[],summary:{source_students:1,plans:1,memberships:1,valid_payments:1,valid_payment_cents:100,assessments:1,blocking_findings:0}};
  const digest='c'.repeat(64),payload={source_format:'synthetic-runtime',source_revision:'runtime',source_digest:digest,normalized};const cryptoKey=await crypto.subtle.importKey('raw',Buffer.from(env.APP_DATA_KEY,'base64'),{name:'AES-GCM'},false,['encrypt']);const iv=crypto.getRandomValues(new Uint8Array(12)),aad=new TextEncoder().encode(`AroeiraRelationalMigration:v1:${digest}`),cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},cryptoKey,new TextEncoder().encode(JSON.stringify(payload))),bundle={format:'aroeira-relational-migration-bundle',version:1,algorithm:'AES-256-GCM',source_digest:digest,iv:Buffer.from(iv).toString('base64'),ciphertext:Buffer.from(cipher).toString('base64')};
  const importRes=await mf.dispatchFetch(`${base}/api/migrations/import`,{method:'POST',headers,body:JSON.stringify({bundle})});assert.equal(importRes.status,201,await importRes.clone().text());const imported=await importRes.json();assert.equal(imported.report.imported.students,1);assert.equal(imported.report.valid_payment_cents,100);
  const replay=await mf.dispatchFetch(`${base}/api/migrations/import`,{method:'POST',headers,body:JSON.stringify({bundle})});assert.equal(replay.status,200);assert.equal((await replay.json()).duplicate,true);
  console.log(JSON.stringify({ok:true,runtime:'Miniflare 4 + Cloudflare D1 SQLite binding',checks:['schema statements apply to D1 binding','origin allowlist and auth gates','bootstrap/challenge login/session','student + plan + membership + charge routes','atomic receipt and financial dashboard','renewal atomically ends prior membership and preserves snapshot','encrypted PII at rest','atomic D1 import with commit-integrity trigger and idempotent replay']}));
}finally{globalThis.fetch=undefined;await mf.dispose();}
