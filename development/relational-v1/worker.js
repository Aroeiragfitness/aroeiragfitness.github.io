'use strict';
import { importEncryptedMigrationBundle } from './d1_importer.js';

// Relational v1 foundation. This Worker is NOT deployed to production.
// It requires AUTH_BOOTSTRAP_SECRET and a 32-byte base64 APP_DATA_KEY.
const KDF_ITERATIONS = 600_000;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}
function unb64(s) {
  const v = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(v), c => c.charCodeAt(0));
}
async function digest(value) { return new Uint8Array(await crypto.subtle.digest('SHA-256', typeof value === 'string' ? encoder.encode(value) : value)); }
function eq(a, b) {
  const x = String(a || ''), y = String(b || ''); let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
  return d === 0;
}
function nowIso() { return new Date().toISOString(); }
function uuid() { return crypto.randomUUID(); }
function headers(origin, env) {
  const h = {
    'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store, max-age=0',
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"
  };
  if (origin && origin === env.ALLOWED_ORIGIN) {
    h['Access-Control-Allow-Origin'] = env.ALLOWED_ORIGIN;
    h['Access-Control-Allow-Methods'] = 'GET,POST,PUT,PATCH,DELETE,OPTIONS';
    h['Access-Control-Allow-Headers'] = 'Authorization,Content-Type,Idempotency-Key,If-Match,X-Bootstrap-Secret';
    h['Access-Control-Max-Age'] = '600'; h.Vary = 'Origin';
  }
  return h;
}
function json(body, status, origin, env) { return new Response(JSON.stringify(body), { status, headers: headers(origin, env) }); }
async function bodyJson(req,maxBytes=128*1024) {
  const length=Number(req.headers.get('Content-Length')||0);
  if(length>maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  const text = await req.text();
  if (encoder.encode(text).length > maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  try { return JSON.parse(text || '{}'); } catch { throw new Error('INVALID_JSON'); }
}
function validDate(s) {
  if(typeof s!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d=new Date(`${s}T00:00:00.000Z`);
  return !Number.isNaN(d.getTime())&&d.toISOString().slice(0,10)===s;
}
function cents(v) { return Number.isSafeInteger(v) && v >= 0; }
function keyring(env){
  let keys={};if(env.APP_DATA_KEYS){try{keys=JSON.parse(env.APP_DATA_KEYS)}catch{throw new Error('APP_DATA_KEYS_INVALID')}}
  if(env.APP_DATA_KEY&&!keys['1'])keys['1']=env.APP_DATA_KEY;
  for(const [v,value] of Object.entries(env))if(/^APP_DATA_KEY_V[1-9][0-9]*$/.test(v))keys[v.slice('APP_DATA_KEY_V'.length)]=value;
  return keys;
}
function currentKeyVersion(env){const v=Number(env.APP_DATA_CURRENT_VERSION||1);if(!Number.isSafeInteger(v)||v<1||v>99)throw new Error('APP_DATA_CURRENT_VERSION_INVALID');return v;}
async function appKey(env,version=currentKeyVersion(env)) {
  const encoded=keyring(env)[String(version)]||env[`APP_DATA_KEY_V${version}`];if(!encoded)throw new Error(`APP_DATA_KEY_VERSION_UNAVAILABLE_${version}`);
  const raw=unb64(encoded);if(raw.length!==32)throw new Error(`APP_DATA_KEY_VERSION_INVALID_${version}`);
  return crypto.subtle.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);
}
async function encryptJson(value,entityId,env) {
  const version=currentKeyVersion(env),key=await appKey(env,version),iv=crypto.getRandomValues(new Uint8Array(12));
  const aad=encoder.encode(`AroeiraRelational:v1:${entityId}`);
  const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},key,encoder.encode(JSON.stringify(value)));
  return {ciphertext:b64(new Uint8Array(data)),iv:b64(iv),version};
}
async function decryptJson(ciphertext,iv,entityId,env,version=1) {
  const key=await appKey(env,Number(version)||1),aad=encoder.encode(`AroeiraRelational:v1:${entityId}`);
  const data=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(iv),additionalData:aad},key,unb64(ciphertext));
  return JSON.parse(decoder.decode(data));
}
async function reencryptBox(box,entityId,env){
  if(!box||typeof box!=='object'||!box.ciphertext||!box.iv)return null;
  const version=Number(box.version||box.encryption_version||1),current=currentKeyVersion(env);if(version>=current)return null;
  const value=await decryptJson(box.ciphertext,box.iv,entityId,env,version),next=await encryptJson(value,entityId,env);
  const plain=encoder.encode(JSON.stringify(value)),hash=await digest(plain),payloadDigest=Array.from(hash,x=>x.toString(16).padStart(2,'0')).join('');
  return {ciphertext:next.ciphertext,iv:next.iv,version:next.version,encryption_version:next.version,payload_digest:payloadDigest};
}
const SESSION_IDLE_MS = 30 * 60_000;
const SESSION_TOUCH_MS = 5 * 60_000;
async function session(req, env) {
  const h = req.headers.get('Authorization') || '';
  if (!h.startsWith('Bearer ')) return null;
  const token = h.slice(7).trim();
  if (token.length < 40 || token.length > 200) return null;
  const tokenHash = b64(await digest(token)), now = Date.now(), nowText = new Date(now).toISOString();
  const actor = await env.DB.prepare(`SELECT s.id AS session_id, s.admin_id, s.last_seen_at, a.username, a.role
    FROM admin_sessions s JOIN admins a ON a.id=s.admin_id
    WHERE s.token_hash=?1 AND s.revoked_at IS NULL AND s.expires_at>?2 AND s.last_seen_at>?3 AND a.active=1`)
    .bind(tokenHash, nowText, new Date(now - SESSION_IDLE_MS).toISOString()).first();
  if (!actor) return null;
  // Touch at most once every five minutes to enforce inactivity without
  // turning every authenticated request into a D1 write.
  if (now - Date.parse(actor.last_seen_at) >= SESSION_TOUCH_MS) {
    await env.DB.prepare('UPDATE admin_sessions SET last_seen_at=?1 WHERE id=?2 AND last_seen_at=?3 AND revoked_at IS NULL')
      .bind(nowText, actor.session_id, actor.last_seen_at).run();
  }
  return actor;
}
function auditStmt(actor, entityType, entityId, action, requestId, beforeDigest, afterDigest) {
  return { sql: `INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
    VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)`, args: [uuid(), actor.admin_id, entityType, entityId, action, nowIso(), requestId, beforeDigest, afterDigest] };
}
async function recordHash(value,env) {
  if(!env?.AUDIT_HMAC_KEY)throw new Error('AUDIT_HMAC_KEY_NOT_CONFIGURED');
  const raw=unb64(env.AUDIT_HMAC_KEY);if(raw.length<32)throw new Error('AUDIT_HMAC_KEY_INVALID');
  const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(value)))));
}
async function requireActor(req, env) { return session(req, env); }

async function route(req, env) {
  const origin = req.headers.get('Origin') || '';
  if (origin && origin !== env.ALLOWED_ORIGIN) return json({ error: 'FORBIDDEN_ORIGIN' }, 403, '', env);
  if (req.method === 'OPTIONS') return origin === env.ALLOWED_ORIGIN ? new Response(null, { status: 204, headers: headers(origin, env) }) : new Response(null, { status: 403 });
  const url = new URL(req.url), path = url.pathname;
  if (req.method === 'GET' && path === '/api/health') return json({ ok: true, service: 'aroeira-relational-isolated', schema: 1 }, 200, origin, env);
  // Server-side migration freeze: reject all business mutations before route handlers run.
  // Login remains available so the owner can inspect the read-only system during the window.
  if (env.WRITES_PAUSED === 'true' && !['GET','HEAD','OPTIONS'].includes(req.method) && !['/api/auth/login','/api/migrations/import'].includes(path)) {
    return json({ error: 'WRITES_PAUSED' }, 503, origin, env);
  }

  // One-time, isolated-environment provisioning. Delete AUTH_BOOTSTRAP_SECRET
  // after use; this route is never enabled in the production worker in this phase.
  if (req.method === 'POST' && path === '/api/auth/bootstrap') {
    const supplied = req.headers.get('X-Bootstrap-Secret') || '';
    if (!env.AUTH_BOOTSTRAP_SECRET || !eq(supplied, env.AUTH_BOOTSTRAP_SECRET)) return json({ error: 'NOT_FOUND' }, 404, origin, env);
    const state = await env.DB.prepare('SELECT admin_id FROM admin_bootstrap_state WHERE id=1').first();
    if (state) return json({ error: 'BOOTSTRAP_CLOSED' }, 409, origin, env);
    const b = await bodyJson(req), salt = unb64(b.salt || ''), verifier = unb64(b.passwordVerifier || ''), iterations = Number(b.iterations);
    if (typeof b.username !== 'string' || !b.username.trim() || b.username.length > 120 || salt.length !== 16 || verifier.length !== 32 || iterations !== KDF_ITERATIONS) return json({ error: 'INVALID_BOOTSTRAP' }, 400, origin, env);
    const id = uuid(), now = nowIso();
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO admins(id,username,password_salt,password_hash,password_algorithm,password_iterations,role,active,created_at,updated_at)
        SELECT ?1,?2,?3,?4,'PBKDF2-SHA256',?5,'owner',1,?6,?6 WHERE NOT EXISTS(SELECT 1 FROM admin_bootstrap_state WHERE id=1)`)
        .bind(id,b.username.trim(),b.salt,b.passwordVerifier,iterations,now),
      env.DB.prepare(`INSERT INTO admin_bootstrap_state(id,admin_id,initialized_at)
        SELECT 1,?1,?2 WHERE EXISTS(SELECT 1 FROM admins WHERE id=?1) AND NOT EXISTS(SELECT 1 FROM admin_bootstrap_state WHERE id=1)
        ON CONFLICT(id) DO NOTHING`).bind(id,now)
    ]);
    const confirmed=await env.DB.prepare('SELECT admin_id FROM admin_bootstrap_state WHERE id=1').first();
    if(!confirmed||confirmed.admin_id!==id)return json({error:'BOOTSTRAP_CLOSED'},409,origin,env);
    return json({ ok: true, adminId: id }, 201, origin, env);
  }

  // Conventional password authentication over HTTPS. The password is sent only
  // inside the TLS-protected request; the Worker verifies it against the existing
  // PBKDF2-SHA256 verifier and never logs or persists plaintext credentials.
  if (req.method === 'POST' && path === '/api/auth/challenge') return json({ error: 'NOT_FOUND' }, 404, origin, env);
  if (req.method === 'POST' && path === '/api/auth/login') {
    const body = await bodyJson(req), username = String(body.username || '').trim().slice(0, 120), password = body.password;
    if (!username || typeof password !== 'string' || password.length > 1024) return json({ error: 'INVALID_CREDENTIALS' }, 401, origin, env);
    if(!env.RATE_LIMIT_PEPPER||unb64(env.RATE_LIMIT_PEPPER).length<32)return json({error:'AUTH_NOT_CONFIGURED'},503,origin,env);
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    const ipHash = b64(await digest(`${env.RATE_LIMIT_PEPPER}:ip:${ip}`));
    const accountHash = b64(await digest(`${env.RATE_LIMIT_PEPPER}:account:${username.toLowerCase()}`));
    const now=Date.now(), resetAt=new Date(now+15*60_000).toISOString();
    const upsert=`INSERT INTO auth_rate_limits(ip_hash,attempts,reset_at) VALUES(?1,1,?2)
      ON CONFLICT(ip_hash) DO UPDATE SET attempts=CASE WHEN auth_rate_limits.reset_at<=?3 THEN 1 ELSE auth_rate_limits.attempts+1 END,
      reset_at=CASE WHEN auth_rate_limits.reset_at<=?3 THEN ?2 ELSE auth_rate_limits.reset_at END`;
    // D1 batch serializes both counters so failed guesses are bounded per IP and
    // normalized account even when an attacker spreads requests over many IPs.
    await env.DB.batch([
      env.DB.prepare(upsert).bind(ipHash,resetAt,nowIso()),
      env.DB.prepare(upsert).bind(accountHash,resetAt,nowIso())
    ]);
    const limits=await env.DB.prepare('SELECT ip_hash,attempts,reset_at FROM auth_rate_limits WHERE ip_hash IN (?1,?2)').bind(ipHash,accountHash).all();
    if(limits.results.some(x=>Date.parse(x.reset_at)>now&&Number(x.attempts)>8))return json({error:'RATE_LIMITED'},429,origin,env);
    let admin=await env.DB.prepare('SELECT * FROM admins WHERE username=?1 AND active=1').bind(username).first();
    const verifyPbkdf2=async row=>{
      if(!row||Number(row.password_iterations)!==KDF_ITERATIONS||row.password_algorithm!=='PBKDF2-SHA256')return false;
      try{
        const material=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
        const derived=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt:unb64(row.password_salt),iterations:KDF_ITERATIONS,hash:'SHA-256'},material,256));
        const storedVerifier=unb64(row.password_hash);
        return storedVerifier.length===32&&eq(b64(derived),b64(storedVerifier));
      }catch{return false}
    };
    let valid=await verifyPbkdf2(admin);
    // One-time migration of the existing owner's login verifier: the old system
    // stores SHA-256(salt:password). Compare it only in memory, then persist a
    // fresh salted PBKDF2 verifier and remove the legacy Worker secrets afterward.
    if(!admin&&env.LEGACY_ADMIN_SALT&&env.LEGACY_ADMIN_HASH&&username.toLowerCase()===(env.LEGACY_ADMIN_USERNAME||'admin').toLowerCase()){
      const legacyDigest=b64(await digest(`${env.LEGACY_ADMIN_SALT}:${password}`));
      const legacyExpected=String(env.LEGACY_ADMIN_HASH||'').trim().toLowerCase();
      if(eq(Array.from(unb64(legacyDigest),x=>x.toString(16).padStart(2,'0')).join(''),legacyExpected)){
        const salt=crypto.getRandomValues(new Uint8Array(16)),saltText=b64(salt),material=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
        const derived=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',salt,iterations:KDF_ITERATIONS,hash:'SHA-256'},material,256));
        const id=uuid(),created=nowIso();
        await env.DB.batch([
          env.DB.prepare(`INSERT INTO admins(id,username,password_salt,password_hash,password_algorithm,password_iterations,role,active,created_at,updated_at)
            SELECT ?1,?2,?3,?4,'PBKDF2-SHA256',?5,'owner',1,?6,?6 WHERE NOT EXISTS(SELECT 1 FROM admins)`).bind(id,username.trim(),saltText,b64(derived),KDF_ITERATIONS,created),
          env.DB.prepare(`INSERT INTO admin_bootstrap_state(id,admin_id,initialized_at)
            SELECT 1,id,?1 FROM admins WHERE username=?2 ON CONFLICT(id) DO NOTHING`).bind(created,username.trim())
        ]);
        admin=await env.DB.prepare('SELECT * FROM admins WHERE username=?1 AND active=1').bind(username).first();
        valid=await verifyPbkdf2(admin);
      }
    }
    if(!valid)return json({error:'INVALID_CREDENTIALS'},401,origin,env);
    await env.DB.batch([
      env.DB.prepare('DELETE FROM auth_rate_limits WHERE ip_hash=?1').bind(ipHash),
      env.DB.prepare('DELETE FROM auth_rate_limits WHERE ip_hash=?1').bind(accountHash)
    ]);
    const token = b64(crypto.getRandomValues(new Uint8Array(32))), tokenHash = b64(await digest(token)), sid = uuid(), time = Date.now();
    await env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at<?1 OR revoked_at<?2').bind(nowIso(),new Date(time-30*24*60*60_000).toISOString()).run();
    await env.DB.prepare('INSERT INTO admin_sessions(id,admin_id,token_hash,created_at,expires_at,last_seen_at) VALUES(?1,?2,?3,?4,?5,?4)')
      .bind(sid, admin.id, tokenHash, nowIso(), new Date(time + 8 * 60 * 60_000).toISOString()).run();
    return json({ token, expiresIn: 28800, user: { id: admin.id, username: admin.username, role: admin.role } }, 200, origin, env);
  }
  if (req.method === 'POST' && path === '/api/auth/logout') {
    const actor = await session(req, env);
    if (actor) await env.DB.prepare('UPDATE admin_sessions SET revoked_at=?1 WHERE id=?2').bind(nowIso(), actor.session_id).run();
    return json({ ok: true }, 200, origin, env);
  }

  const actor = await requireActor(req, env);
  if (!actor) return json({ error: 'UNAUTHORIZED' }, 401, origin, env);
  if (req.method === 'GET' && path === '/api/me') return json({ user: { id: actor.admin_id, username: actor.username, role: actor.role } }, 200, origin, env);
  if(req.method==='GET'&&path==='/api/dashboard/summary'){
    const asOf=String(url.searchParams.get('asOf')||nowIso().slice(0,10));if(!validDate(asOf))return json({error:'INVALID_AS_OF_DATE'},400,origin,env);
    const day=new Date(`${asOf}T00:00:00.000Z`),monthStart=`${asOf.slice(0,7)}-01`;day.setUTCMonth(day.getUTCMonth()+1,1);const nextMonth=day.toISOString().slice(0,10),yearStart=`${asOf.slice(0,4)}-01-01`,nextYear=`${Number(asOf.slice(0,4))+1}-01-01`,weekEnd=new Date(`${asOf}T00:00:00.000Z`);weekEnd.setUTCDate(weekEnd.getUTCDate()+8);const upcomingEnd=weekEnd.toISOString().slice(0,10);
    const students=await env.DB.prepare("SELECT lifecycle_status AS status,COUNT(*) AS count FROM students GROUP BY lifecycle_status").all();
    const balances=await env.DB.prepare(`SELECT calculated_status AS status,COUNT(*) AS count,COALESCE(SUM(balance_cents),0) AS balance_cents FROM v_monthly_charge_balance WHERE balance_cents>0 AND calculated_status!='void' GROUP BY calculated_status`).all();
    const overdue=await env.DB.prepare(`SELECT COUNT(*) AS count,COALESCE(SUM(balance_cents),0) AS balance_cents FROM v_monthly_charge_balance WHERE balance_cents>0 AND calculated_status!='void' AND due_on<?1`).bind(asOf).first();
    const upcoming=await env.DB.prepare(`SELECT COUNT(*) AS count,COALESCE(SUM(balance_cents),0) AS balance_cents FROM v_monthly_charge_balance WHERE balance_cents>0 AND calculated_status!='void' AND due_on>=?1 AND due_on<?2`).bind(asOf,upcomingEnd).first();
    const revenue=await env.DB.prepare(`SELECT COALESCE(SUM(CASE WHEN (CASE WHEN length(received_at)=10 THEN date(received_at) ELSE date(received_at,'-3 hours') END)>=?1 AND (CASE WHEN length(received_at)=10 THEN date(received_at) ELSE date(received_at,'-3 hours') END)<?2 THEN net_received_cents ELSE 0 END),0) AS month_cents,
      COALESCE(SUM(CASE WHEN (CASE WHEN length(received_at)=10 THEN date(received_at) ELSE date(received_at,'-3 hours') END)>=?3 AND (CASE WHEN length(received_at)=10 THEN date(received_at) ELSE date(received_at,'-3 hours') END)<?4 THEN net_received_cents ELSE 0 END),0) AS year_cents
      FROM v_payment_net_received`).bind(monthStart,nextMonth,yearStart,nextYear).first();
    return json({asOf,timezone:'America/Sao_Paulo',students:Object.fromEntries(students.results.map(x=>[x.status,Number(x.count)])),outstanding:Object.fromEntries(balances.results.map(x=>[x.status,{count:Number(x.count),balanceCents:Number(x.balance_cents)}])),overdue:{count:Number(overdue.count),balanceCents:Number(overdue.balance_cents)},upcoming7Days:{count:Number(upcoming.count),balanceCents:Number(upcoming.balance_cents)},received:{monthCents:Number(revenue.month_cents),yearCents:Number(revenue.year_cents)},note:'Finance status is derived only from explicitly recorded charges and net receipts. No charge is inferred from a past due date.'},200,origin,env);
  }

  if(path==='/api/security/key-rotation'&&req.method==='GET'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const current=currentKeyVersion(env);await appKey(env,current);
    const counts={};
    const queries={students:'SELECT COUNT(*) AS n FROM students WHERE encryption_version<?1',physicalAssessments:'SELECT COUNT(*) AS n FROM physical_assessments WHERE encryption_version<?1',settings:'SELECT COUNT(*) AS n FROM settings WHERE encryption_version<?1',legacyRecords:'SELECT COUNT(*) AS n FROM legacy_records WHERE encryption_version<?1',planDescriptions:"SELECT COUNT(*) AS n FROM plans WHERE description_ciphertext IS NOT NULL AND COALESCE(json_extract(description_ciphertext,'$.version'),1)<?1",paymentNotes:"SELECT COUNT(*) AS n FROM payments WHERE notes_ciphertext IS NOT NULL AND COALESCE(json_extract(notes_ciphertext,'$.version'),1)<?1",reversalReasons:"SELECT COUNT(*) AS n FROM payment_reversals WHERE COALESCE(json_extract(reason_ciphertext,'$.version'),json_extract(reason_ciphertext,'$.encryption_version'),1)<?1",migrationFindingDetails:"SELECT COUNT(*) AS n FROM migration_findings WHERE details_ciphertext IS NOT NULL AND COALESCE(json_extract(details_ciphertext,'$.version'),json_extract(details_ciphertext,'$.encryption_version'),1)<?1"};
    for(const [name,sql] of Object.entries(queries))counts[name]=Number((await env.DB.prepare(sql).bind(current).first()).n);
    return json({currentVersion:current,remaining:counts,totalRemaining:Object.values(counts).reduce((a,b)=>a+b,0),oldKeysMustRemainAvailable:true},200,origin,env);
  }
  if(path==='/api/security/key-rotation'&&req.method==='POST'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const current=currentKeyVersion(env);await appKey(env,current);const b=await bodyJson(req),limit=Math.max(1,Math.min(4,Number(b.limit)||2)),now=nowIso(),updates=[],rotated={};
    const rows=async(sql,...args)=>(await env.DB.prepare(sql).bind(...args).all()).results;
    const note=async(name,items,make)=>{rotated[name]=0;for(const row of items){const stmt=await make(row);if(stmt){updates.push(stmt);rotated[name]++;}}};
    await note('students',await rows('SELECT id,private_data_ciphertext,private_data_iv,encryption_version,row_version FROM students WHERE encryption_version<?1 ORDER BY id LIMIT ?2',current,limit),async r=>{const z=await reencryptBox({ciphertext:r.private_data_ciphertext,iv:r.private_data_iv,version:r.encryption_version},r.id,env);return z&&env.DB.prepare('UPDATE students SET private_data_ciphertext=?1,private_data_iv=?2,encryption_version=?3,row_version=row_version+1,updated_at=?4 WHERE id=?5 AND encryption_version=?6 AND row_version=?7').bind(z.ciphertext,z.iv,z.version,now,r.id,r.encryption_version,r.row_version);});
    await note('physicalAssessments',await rows('SELECT id,measurements_ciphertext,measurements_iv,encryption_version,notes_ciphertext FROM physical_assessments WHERE encryption_version<?1 ORDER BY id LIMIT ?2',current,limit),async r=>{const z=await reencryptBox({ciphertext:r.measurements_ciphertext,iv:r.measurements_iv,version:r.encryption_version},r.id,env);if(!z)return null;let notes=r.notes_ciphertext;if(notes){const old=JSON.parse(notes),next=await reencryptBox(old,`${r.id}:notes`,env);if(next)notes=JSON.stringify(next);}return env.DB.prepare('UPDATE physical_assessments SET measurements_ciphertext=?1,measurements_iv=?2,encryption_version=?3,notes_ciphertext=?4 WHERE id=?5 AND encryption_version=?6 AND measurements_ciphertext=?7').bind(z.ciphertext,z.iv,z.version,notes,r.id,r.encryption_version,r.measurements_ciphertext);});
    await note('settings',await rows('SELECT setting_key,value_ciphertext,value_iv,encryption_version,row_version FROM settings WHERE encryption_version<?1 ORDER BY setting_key LIMIT ?2',current,limit),async r=>{const z=await reencryptBox({ciphertext:r.value_ciphertext,iv:r.value_iv,version:r.encryption_version},r.setting_key,env);return z&&env.DB.prepare('UPDATE settings SET value_ciphertext=?1,value_iv=?2,encryption_version=?3,row_version=row_version+1,updated_at=?4 WHERE setting_key=?5 AND encryption_version=?6 AND row_version=?7').bind(z.ciphertext,z.iv,z.version,now,r.setting_key,r.encryption_version,r.row_version);});
    await note('plans',await rows("SELECT id,description_ciphertext,row_version FROM plans WHERE description_ciphertext IS NOT NULL AND COALESCE(json_extract(description_ciphertext,'$.version'),1)<?1 ORDER BY id LIMIT ?2",current,limit),async r=>{const old=JSON.parse(r.description_ciphertext),z=await reencryptBox(old,`${r.id}:description`,env);return z&&env.DB.prepare('UPDATE plans SET description_ciphertext=?1,row_version=row_version+1,updated_at=?2 WHERE id=?3 AND row_version=?4 AND description_ciphertext=?5').bind(JSON.stringify(z),now,r.id,r.row_version,r.description_ciphertext);});
    await note('payments',await rows("SELECT id,notes_ciphertext FROM payments WHERE notes_ciphertext IS NOT NULL AND COALESCE(json_extract(notes_ciphertext,'$.version'),1)<?1 ORDER BY id LIMIT ?2",current,limit),async r=>{const old=JSON.parse(r.notes_ciphertext),z=await reencryptBox(old,r.id,env);return z&&env.DB.prepare('UPDATE payments SET notes_ciphertext=?1 WHERE id=?2 AND notes_ciphertext=?3').bind(JSON.stringify(z),r.id,r.notes_ciphertext);});
    await note('reversals',await rows("SELECT id,reason_ciphertext FROM payment_reversals WHERE COALESCE(json_extract(reason_ciphertext,'$.version'),json_extract(reason_ciphertext,'$.encryption_version'),1)<?1 ORDER BY id LIMIT ?2",current,limit),async r=>{const old=JSON.parse(r.reason_ciphertext),z=await reencryptBox(old,r.id,env);return z&&env.DB.prepare('UPDATE payment_reversals SET reason_ciphertext=?1 WHERE id=?2 AND reason_ciphertext=?3').bind(JSON.stringify(z),r.id,r.reason_ciphertext);});
    await note('legacyRecords',await rows('SELECT id,migration_run_id,source_path,payload_ciphertext,payload_iv,encryption_version FROM legacy_records WHERE encryption_version<?1 ORDER BY id LIMIT ?2',current,limit),async r=>{const z=await reencryptBox({ciphertext:r.payload_ciphertext,iv:r.payload_iv,version:r.encryption_version},`legacy:${r.migration_run_id}:${r.source_path}`,env);return z&&env.DB.prepare('UPDATE legacy_records SET payload_ciphertext=?1,payload_iv=?2,encryption_version=?3 WHERE id=?4 AND encryption_version=?5 AND payload_ciphertext=?6').bind(z.ciphertext,z.iv,z.version,r.id,r.encryption_version,r.payload_ciphertext);});
    await note('migrationFindings',await rows("SELECT id,details_ciphertext FROM migration_findings WHERE details_ciphertext IS NOT NULL AND COALESCE(json_extract(details_ciphertext,'$.version'),json_extract(details_ciphertext,'$.encryption_version'),1)<?1 ORDER BY id LIMIT ?2",current,limit),async r=>{const old=JSON.parse(r.details_ciphertext),z=await reencryptBox(old,`finding:${r.id}`,env);return z&&env.DB.prepare('UPDATE migration_findings SET details_ciphertext=?1 WHERE id=?2 AND details_ciphertext=?3').bind(JSON.stringify(z),r.id,r.details_ciphertext);});
    if(!updates.length)return json({ok:true,currentVersion:current,rotated,remaining:0},200,origin,env);
    const rid=uuid(),before=await recordHash({keyVersionLessThan:current},env),after=await recordHash(rotated,env),a=auditStmt(actor,'cryptographic_key','rotation','batch_reencrypted',rid,before,after);
    updates.push(env.DB.prepare(a.sql).bind(...a.args));await env.DB.batch(updates);
    return json({ok:true,currentVersion:current,rotated,totalRotated:Object.values(rotated).reduce((x,y)=>x+y,0),note:'Keep all prior key versions until remaining=0 and an independent recovery copy has been verified.'},200,origin,env);
  }
  if (path === '/api/physical-assessments' && req.method === 'GET') {
    const studentId = String(url.searchParams.get('studentId') || '');
    const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit')) || 50));
    const { results } = await env.DB.prepare(`SELECT id,student_id,assessed_on,measurements_ciphertext,measurements_iv,encryption_version,notes_ciphertext,created_at,legacy_id
      FROM physical_assessments WHERE (?1='' OR student_id=?1) ORDER BY assessed_on DESC LIMIT ?2`).bind(studentId,limit).all();
    const items=[];
    for (const r of results) {
      const measurements=await decryptJson(r.measurements_ciphertext,r.measurements_iv,r.id,env,r.encryption_version);
      let notes='';if(r.notes_ciphertext){const box=JSON.parse(r.notes_ciphertext);notes=(await decryptJson(box.ciphertext,box.iv,`${r.id}:notes`,env,box.version)).notes||'';}
      items.push({id:r.id,studentId:r.student_id,assessedOn:r.assessed_on,measurements,notes,createdAt:r.created_at,legacyId:r.legacy_id});
    }
    return json({items},200,origin,env);
  }
  if (path === '/api/physical-assessments' && req.method === 'POST') {
    const b=await bodyJson(req), id=uuid(), now=nowIso(), requestId=uuid();
    if (!/^[0-9a-f-]{36}$/i.test(String(b.studentId||'')) || !validDate(b.assessedOn) || !b.measurements || typeof b.measurements!=='object' || Array.isArray(b.measurements)) return json({error:'INVALID_ASSESSMENT'},400,origin,env);
    if (!await env.DB.prepare("SELECT id FROM students WHERE id=?1 AND lifecycle_status!='archived'").bind(b.studentId).first()) return json({error:'STUDENT_NOT_FOUND'},404,origin,env);
    const measures=await encryptJson(b.measurements,id,env), notes=b.notes?await encryptJson({notes:String(b.notes).slice(0,2000)},`${id}:notes`,env):null;
    const a=auditStmt(actor,'physical_assessment',id,'created',requestId,null,await recordHash({studentId:b.studentId,assessedOn:b.assessedOn},env));
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO physical_assessments(id,student_id,assessed_on,measurements_ciphertext,measurements_iv,encryption_version,notes_ciphertext,recorded_by,created_at)
       VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)`).bind(id,b.studentId,b.assessedOn,measures.ciphertext,measures.iv,measures.version,notes?JSON.stringify(notes):null,actor.admin_id,now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);
    return json({id,studentId:b.studentId,assessedOn:b.assessedOn,createdAt:now},201,origin,env);
  }
  if (path === '/api/settings' && req.method === 'GET') {
    if(actor.role!=='owner') return json({error:'FORBIDDEN'},403,origin,env);
    const {results}=await env.DB.prepare('SELECT setting_key,value_ciphertext,value_iv,encryption_version,updated_at,row_version FROM settings ORDER BY setting_key').all();
    const items=[]; for(const r of results) items.push({key:r.setting_key,value:await decryptJson(r.value_ciphertext,r.value_iv,r.setting_key,env,r.encryption_version),updatedAt:r.updated_at,rowVersion:r.row_version});
    return json({items},200,origin,env);
  }
  if (path === '/api/settings' && req.method === 'PUT') {
    if(actor.role!=='owner') return json({error:'FORBIDDEN'},403,origin,env);
    const b=await bodyJson(req); if(typeof b.key!=='string'||! /^[a-z][a-z0-9_.-]{1,79}$/i.test(b.key)||b.value===undefined||!Number.isSafeInteger(b.rowVersion)||b.rowVersion<0) return json({error:'INVALID_SETTING'},400,origin,env);
    const old=await env.DB.prepare('SELECT row_version,value_ciphertext,value_iv,encryption_version FROM settings WHERE setting_key=?1').bind(b.key).first();
    if(Number(old?.row_version||0)!==b.rowVersion) return json({error:'CONFLICT',rowVersion:Number(old?.row_version||0)},409,origin,env);
    const enc=await encryptJson(b.value,b.key,env),now=nowIso(),rid=uuid(),after=await recordHash(b.value,env);
    const a=auditStmt(actor,'setting',b.key,old?'updated':'created',rid,old?await recordHash(await decryptJson(old.value_ciphertext,old.value_iv,b.key,env,old.encryption_version),env):null,after);
    const mutation=old
      ?env.DB.prepare(`UPDATE settings SET value_ciphertext=?1,value_iv=?2,encryption_version=?3,updated_by=?4,updated_at=?5,row_version=row_version+1 WHERE setting_key=?6 AND row_version=?7`)
        .bind(enc.ciphertext,enc.iv,enc.version,actor.admin_id,now,b.key,b.rowVersion)
      :env.DB.prepare(`INSERT INTO settings(setting_key,value_ciphertext,value_iv,encryption_version,updated_by,updated_at,row_version) VALUES(?1,?2,?3,?4,?5,?6,1)`)
        .bind(b.key,enc.ciphertext,enc.iv,enc.version,actor.admin_id,now);
    const auditConditional=env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
      SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM settings WHERE setting_key=?4 AND row_version=?10 AND value_ciphertext=?11)`)
      .bind(...a.args,b.rowVersion+1,enc.ciphertext);
    await env.DB.batch([mutation,auditConditional]);
    const saved=await env.DB.prepare('SELECT id FROM audit_log WHERE request_id=?1 AND entity_type=\'setting\'').bind(rid).first();
    if(!saved) return json({error:'CONFLICT'},409,origin,env);
    const current=await env.DB.prepare('SELECT row_version FROM settings WHERE setting_key=?1').bind(b.key).first();
    return json({key:b.key,rowVersion:current.row_version,updatedAt:now},200,origin,env);
  }
  if(path==='/api/migrations/import'&&req.method==='POST'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const b=await bodyJson(req,8*1024*1024);if(!b.bundle||typeof b.bundle!=='object')return json({error:'INVALID_MIGRATION_BUNDLE'},400,origin,env);
    try{const result=await importEncryptedMigrationBundle(env.DB,b.bundle,env,actor);return json(result,result.duplicate?200:201,origin,env)}catch(error){
      const clientErrors=['INVALID_MIGRATION_ENVELOPE','INVALID_MIGRATION_SHAPE','INVALID_STUDENTS_ID','INVALID_PLANS_ID','INVALID_MEMBERSHIPS_ID','INVALID_PAYMENTS_ID','INVALID_ASSESSMENTS_ID','INVALID_STUDENT','INVALID_PLAN','INVALID_MEMBERSHIP','INVALID_PAYMENT','INVALID_ASSESSMENT','INVALID_ARCHIVE_PATHS','INVALID_FINDINGS','MIGRATION_TOTAL_MISMATCH','MIGRATION_DIGEST_MISMATCH','BLOCKING_FINDINGS_PRESENT'];
      if(error?.message==='OWNER_REQUIRED')return json({error:'FORBIDDEN'},403,origin,env);
      if(clientErrors.includes(error?.message))return json({error:error.message},409,origin,env);
      throw error;
    }
  }
  if(path==='/api/migrations'&&req.method==='GET'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const limit=Math.max(1,Math.min(50,Number(url.searchParams.get('limit'))||20)),{results}=await env.DB.prepare('SELECT id,source_format,source_revision,source_digest,status,started_at,finished_at,report_json FROM migration_runs ORDER BY started_at DESC LIMIT ?1').bind(limit).all();
    return json({items:results.map(x=>({id:x.id,sourceFormat:x.source_format,sourceRevision:x.source_revision,sourceDigest:x.source_digest,status:x.status,startedAt:x.started_at,finishedAt:x.finished_at,report:JSON.parse(x.report_json||'{}')}))},200,origin,env);
  }
  const migrationMatch=path.match(/^\/api\/migrations\/([0-9a-f-]{36})$/i);
  if(migrationMatch&&req.method==='GET'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const run=await env.DB.prepare('SELECT id,source_format,source_revision,source_digest,status,started_at,finished_at,report_json FROM migration_runs WHERE id=?1').bind(migrationMatch[1]).first();if(!run)return json({error:'NOT_FOUND'},404,origin,env);
    const {results}=await env.DB.prepare('SELECT severity,finding_code,COUNT(*) AS count FROM migration_findings WHERE migration_run_id=?1 GROUP BY severity,finding_code ORDER BY severity,finding_code').bind(run.id).all();
    return json({id:run.id,sourceFormat:run.source_format,sourceRevision:run.source_revision,sourceDigest:run.source_digest,status:run.status,startedAt:run.started_at,finishedAt:run.finished_at,report:JSON.parse(run.report_json||'{}'),findings:results.map(x=>({severity:x.severity,code:x.finding_code,count:Number(x.count)}))},200,origin,env);
  }
  const migrationReconMatch=path.match(/^\/api\/migrations\/([0-9a-f-]{36})\/reconciliation$/i);
  if(migrationReconMatch&&req.method==='GET'){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const runId=migrationReconMatch[1],run=await env.DB.prepare('SELECT id,status,source_digest FROM migration_runs WHERE id=?1').bind(runId).first();if(!run)return json({error:'NOT_FOUND'},404,origin,env);
    const {results:manifest}=await env.DB.prepare('SELECT entity_type,expected_ids_json,expected_count,expected_cents FROM migration_verification WHERE migration_run_id=?1 ORDER BY entity_type').bind(runId).all();
    const tables={students:'students',plans:'plans',memberships:'memberships',payments:'payments',physical_assessments:'physical_assessments',legacy_records:'legacy_records',migration_findings:'migration_findings'},items=[];
    for(const m of manifest){const table=tables[m.entity_type];let actual=0,missing=0,actualCents=0;
      for(let start=0;start<Number(m.expected_count);start+=400){const parsed=JSON.parse(m.expected_ids_json),ids=parsed.slice(start,start+400);if(!ids.length)continue;const rows=await env.DB.prepare(`SELECT e.value AS expected_id,t.id AS actual_id${m.entity_type==='payments'?',t.amount_cents':''} FROM json_each(?1) e LEFT JOIN ${table} t ON t.id=e.value LIMIT ?2 OFFSET ?3`).bind(m.expected_ids_json,400,start).all();
        for(const r of rows.results){if(r.actual_id)actual++;else missing++;if(m.entity_type==='payments'&&r.actual_id)actualCents+=Number(r.amount_cents);}}
      if(m.entity_type==='legacy_records'||m.entity_type==='migration_findings'){
        const scoped=await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE migration_run_id=?1`).bind(runId).first();actual=Number(scoped.n);missing=Math.max(0,Number(m.expected_count)-actual);
      }
      items.push({entityType:m.entity_type,expectedCount:Number(m.expected_count),actualCount:actual,missingCount:missing,expectedCents:Number(m.expected_cents),actualCents:m.entity_type==='payments'?actualCents:null,match:actual===Number(m.expected_count)&&missing===0&&(m.entity_type!=='payments'||actualCents===Number(m.expected_cents))});
    }
    return json({migrationRunId:runId,status:run.status,sourceDigest:run.source_digest,items,complete:run.status==='committed'&&items.length===7&&items.every(x=>x.match),note:'Counts/IDs and net imported payment principal only; no PII is returned.'},200,origin,env);
  }
  if(path==='/api/admins'&&req.method==='GET'){
    if(actor.role!=='owner') return json({error:'FORBIDDEN'},403,origin,env);
    const {results}=await env.DB.prepare('SELECT id,username,role,active,created_at,updated_at FROM admins ORDER BY username').all(); return json({items:results},200,origin,env);
  }
  if(path==='/api/admins'&&req.method==='POST'){
    if(actor.role!=='owner') return json({error:'FORBIDDEN'},403,origin,env);
    const b=await bodyJson(req),salt=unb64(b.salt||''),verifier=unb64(b.passwordVerifier||''),iterations=Number(b.iterations);
    if(typeof b.username!=='string'||!b.username.trim()||b.username.length>120||salt.length!==16||verifier.length!==32||iterations!==KDF_ITERATIONS||!['owner','manager'].includes(b.role)) return json({error:'INVALID_ADMIN'},400,origin,env);
    const id=uuid(),now=nowIso(),rid=uuid(),a=auditStmt(actor,'admin',id,'created',rid,null,await recordHash({username:b.username.trim(),role:b.role},env));
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO admins(id,username,password_salt,password_hash,password_algorithm,password_iterations,role,active,created_at,updated_at) VALUES(?1,?2,?3,?4,'PBKDF2-SHA256',?5,?6,1,?7,?7)`).bind(id,b.username.trim(),b.salt,b.passwordVerifier,iterations,b.role,now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);
    return json({id,username:b.username.trim(),role:b.role,active:true,createdAt:now,updatedAt:now},201,origin,env);
  }
  const adminMatch=path.match(/^\/api\/admins\/([0-9a-f-]{36})(?:\/(sessions))?$/i);
  if(adminMatch&&req.method==='GET'&&adminMatch[2]){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const target=adminMatch[1],{results}=await env.DB.prepare('SELECT id,created_at,expires_at,last_seen_at,revoked_at FROM admin_sessions WHERE admin_id=?1 ORDER BY created_at DESC LIMIT 200').bind(target).all();
    return json({items:results.map(x=>({id:x.id,createdAt:x.created_at,expiresAt:x.expires_at,lastSeenAt:x.last_seen_at,revokedAt:x.revoked_at,active:!x.revoked_at&&Date.parse(x.expires_at)>Date.now()}))},200,origin,env);
  }
  if(adminMatch&&req.method==='DELETE'&&adminMatch[2]){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const target=adminMatch[1],exists=await env.DB.prepare('SELECT id FROM admins WHERE id=?1').bind(target).first();if(!exists)return json({error:'NOT_FOUND'},404,origin,env);
    const now=nowIso(),rid=uuid(),a=auditStmt(actor,'admin',target,'sessions_revoked',rid,null,await recordHash({targetAdminId:target,revokedAt:now},env));
    const mutation=env.DB.prepare('UPDATE admin_sessions SET revoked_at=?1 WHERE admin_id=?2 AND revoked_at IS NULL').bind(now,target);
    const audit=env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM admins WHERE id=?4)`).bind(...a.args);
    await env.DB.batch([mutation,audit]);return json({ok:true,adminId:target,revokedAt:now},200,origin,env);
  }
  if(adminMatch&&req.method==='PATCH'&&!adminMatch[2]){
    if(actor.role!=='owner')return json({error:'FORBIDDEN'},403,origin,env);
    const target=adminMatch[1],b=await bodyJson(req),old=await env.DB.prepare('SELECT id,username,role,active,updated_at FROM admins WHERE id=?1').bind(target).first();
    if(!old)return json({error:'NOT_FOUND'},404,origin,env);
    if(typeof b.expectedUpdatedAt!=='string'||b.expectedUpdatedAt!==old.updated_at)return json({error:'CONFLICT',updatedAt:old.updated_at},409,origin,env);
    if((b.role!==undefined&&!['owner','manager'].includes(b.role))||(b.active!==undefined&&typeof b.active!=='boolean')||b.role===undefined&&b.active===undefined&&b.passwordVerifier===undefined)return json({error:'INVALID_ADMIN_UPDATE'},400,origin,env);
    if(target===actor.admin_id&&b.active===false)return json({error:'CANNOT_DEACTIVATE_CURRENT_ADMIN'},409,origin,env);
    const changingPassword=b.passwordVerifier!==undefined||b.salt!==undefined;
    if(changingPassword&&(typeof b.passwordVerifier!=='string'||typeof b.salt!=='string'||unb64(b.salt).length!==16||unb64(b.passwordVerifier).length!==32||Number(b.iterations)!==KDF_ITERATIONS))return json({error:'INVALID_PASSWORD_VERIFIER'},400,origin,env);
    const nextRole=b.role??old.role,nextActive=b.active===undefined?Boolean(old.active):b.active,now=new Date(Math.max(Date.now(),Date.parse(old.updated_at)+1)).toISOString(),rid=uuid();
    if(old.role==='owner'&&old.active===1&&(nextRole!=='owner'||!nextActive)){
      const owners=await env.DB.prepare("SELECT COUNT(*) AS n FROM admins WHERE role='owner' AND active=1 AND id!=?1").bind(target).first();
      if(Number(owners.n)<1)return json({error:'LAST_ACTIVE_OWNER'},409,origin,env);
    }
    const before=await recordHash({role:old.role,active:old.active===1,updatedAt:old.updated_at},env);
    const after=await recordHash({role:nextRole,active:nextActive,passwordChanged:changingPassword,updatedAt:now},env);
    const a=auditStmt(actor,'admin',target,changingPassword?'credentials_or_access_updated':'access_updated',rid,before,after);
    const sql=changingPassword
      ?`UPDATE admins SET role=?1,active=?2,password_salt=?3,password_hash=?4,password_iterations=?5,updated_at=?6 WHERE id=?7 AND updated_at=?8 AND (role!='owner' OR active=0 OR (?1='owner' AND ?2=1) OR EXISTS(SELECT 1 FROM admins o WHERE o.role='owner' AND o.active=1 AND o.id!=?7))`
      :`UPDATE admins SET role=?1,active=?2,updated_at=?3 WHERE id=?4 AND updated_at=?5 AND (role!='owner' OR active=0 OR (?1='owner' AND ?2=1) OR EXISTS(SELECT 1 FROM admins o WHERE o.role='owner' AND o.active=1 AND o.id!=?4))`;
    const mutation=changingPassword
      ?env.DB.prepare(sql).bind(nextRole,nextActive?1:0,b.salt,b.passwordVerifier,KDF_ITERATIONS,now,target,old.updated_at)
      :env.DB.prepare(sql).bind(nextRole,nextActive?1:0,now,target,old.updated_at);
    const revoke=(changingPassword||!nextActive)
      ?env.DB.prepare('UPDATE admin_sessions SET revoked_at=?1 WHERE admin_id=?2 AND revoked_at IS NULL AND EXISTS(SELECT 1 FROM admins WHERE id=?2 AND updated_at=?1)').bind(now,target)
      :env.DB.prepare('SELECT 1').bind();
    const audit=env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM admins WHERE id=?4 AND updated_at=?10)`).bind(...a.args,now);
    await env.DB.batch([mutation,revoke,audit]);
    const saved=await env.DB.prepare('SELECT id,username,role,active,updated_at FROM admins WHERE id=?1').bind(target).first();
    if(!saved||saved.updated_at!==now)return json({error:old.role==='owner'&&old.active===1&&(!nextActive||nextRole!=='owner')?'LAST_ACTIVE_OWNER':'CONFLICT'},409,origin,env);
    return json({id:saved.id,username:saved.username,role:saved.role,active:!!saved.active,updatedAt:saved.updated_at,sessionsRevoked:changingPassword||!nextActive},200,origin,env);
  }
  if (path === '/api/plans' && req.method === 'GET') {
    const { results } = await env.DB.prepare(`SELECT p.id,p.name,p.description_ciphertext,p.amount_cents,p.billing_period,p.period_count,p.valid_from,p.valid_until,p.active,p.created_at,p.updated_at,p.row_version,
      (SELECT COUNT(DISTINCT m.student_id) FROM memberships m WHERE m.plan_id=p.id) AS linked_students
      FROM plans p ORDER BY p.active DESC,p.name`).all();
    const today=nowIso().slice(0,10),items=[];
    for(const p of results){let description='';if(p.description_ciphertext){const enc=JSON.parse(p.description_ciphertext);description=(await decryptJson(enc.ciphertext,enc.iv,`${p.id}:description`,env,enc.version)).description||'';}
      items.push({...p,description,active:Boolean(p.active),available:Boolean(p.active)&&(!p.valid_from||p.valid_from<=today)&&(!p.valid_until||p.valid_until>=today),amountCents:Number(p.amount_cents),rowVersion:Number(p.row_version),linkedStudents:Number(p.linked_students)});}
    return json({ items }, 200, origin, env);
  }
  const planMatch=path.match(/^\/api\/plans\/([0-9a-f-]{36})$/i);
  if(planMatch&&req.method==='PATCH'){
    const id=planMatch[1],b=await bodyJson(req),old=await env.DB.prepare('SELECT * FROM plans WHERE id=?1').bind(id).first();
    if(!old)return json({error:'NOT_FOUND'},404,origin,env);
    if(!Number.isSafeInteger(b.rowVersion)||Number(old.row_version)!==b.rowVersion)return json({error:'CONFLICT',rowVersion:old.row_version},409,origin,env);
    const name=b.name===undefined?old.name:String(b.name).trim(),amount=b.amountCents===undefined?Number(old.amount_cents):b.amountCents;
    const period=b.billingPeriod===undefined?old.billing_period:b.billingPeriod,periodCount=b.periodCount===undefined?Number(old.period_count):b.periodCount;
    if(b.active!==undefined&&typeof b.active!=='boolean')return json({error:'INVALID_PLAN'},400,origin,env);
    const active=b.active===undefined?Number(old.active):Number(b.active),validFrom=b.validFrom===undefined?old.valid_from:b.validFrom,validUntil=b.validUntil===undefined?old.valid_until:b.validUntil;
    let previousDescription='';if(old.description_ciphertext){const enc=JSON.parse(old.description_ciphertext);previousDescription=(await decryptJson(enc.ciphertext,enc.iv,`${id}:description`,env,enc.version)).description||'';}
    const description=b.description===undefined?previousDescription:String(b.description).trim();
    if(!name||name.length>80||!cents(amount)||!['day','week','month','year','custom'].includes(period)||!Number.isSafeInteger(periodCount)||periodCount<1||periodCount>365||description.length>1000||(validFrom&&!validDate(validFrom))||(validUntil&&!validDate(validUntil))||(validFrom&&validUntil&&validUntil<validFrom))return json({error:'INVALID_PLAN'},400,origin,env);
    const descriptionEncrypted=description?JSON.stringify(await encryptJson({description},`${id}:description`,env)):null;
    const now=nowIso(),rid=uuid(),before=await recordHash({name:old.name,amountCents:old.amount_cents,billingPeriod:old.billing_period,periodCount:old.period_count,active:old.active,validFrom:old.valid_from,validUntil:old.valid_until,description:previousDescription},env);
    const after=await recordHash({name,amountCents:amount,billingPeriod:period,periodCount,active,validFrom,validUntil,description},env);const a=auditStmt(actor,'plan',id,'updated',rid,before,after);
    await env.DB.batch([
      env.DB.prepare('UPDATE plans SET name=?1,description_ciphertext=?2,amount_cents=?3,billing_period=?4,period_count=?5,valid_from=?6,valid_until=?7,active=?8,updated_at=?9,row_version=row_version+1 WHERE id=?10 AND row_version=?11').bind(name,descriptionEncrypted,amount,period,periodCount,validFrom,validUntil,active,now,id,b.rowVersion),
      env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM plans WHERE id=?4 AND row_version=?10 AND updated_at=?11)`)
        .bind(...a.args,b.rowVersion+1,now)
    ]);
    const confirmed=await env.DB.prepare('SELECT id FROM audit_log WHERE request_id=?1').bind(rid).first();
    if(!confirmed)return json({error:'CONFLICT'},409,origin,env);
    return json({id,name,description,amountCents:amount,billingPeriod:period,periodCount,active:Boolean(active),validFrom,validUntil,rowVersion:b.rowVersion+1,updatedAt:now},200,origin,env);
  }
  if (path === '/api/plans' && req.method === 'POST') {
    const b = await bodyJson(req), id = uuid(), now = nowIso(), requestId = uuid(),periodCount=b.periodCount===undefined?1:b.periodCount;
    const description=typeof b.description==='string'?b.description.trim():'';
    if (typeof b.name !== 'string' || !b.name.trim() || b.name.length > 80 || !cents(b.amountCents) || !['day','week','month','year','custom'].includes(b.billingPeriod) || !Number.isSafeInteger(periodCount) || periodCount<1 || periodCount>365 || description.length>1000 || (b.validFrom&&!validDate(b.validFrom)) || (b.validUntil&&!validDate(b.validUntil)) || (b.validFrom&&b.validUntil&&b.validUntil<b.validFrom)) return json({ error: 'INVALID_PLAN' }, 400, origin, env);
    const record = { name: b.name.trim(), amountCents: b.amountCents, billingPeriod: b.billingPeriod, periodCount, validFrom:b.validFrom||null,validUntil:b.validUntil||null,description };
    const enc=description?JSON.stringify(await encryptJson({description},`${id}:description`,env)):null;
    const a = auditStmt(actor, 'plan', id, 'created', requestId, null, await recordHash(record,env));
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO plans(id,name,description_ciphertext,amount_cents,billing_period,period_count,valid_from,valid_until,active,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,?9,?9)`)
        .bind(id, record.name,enc,record.amountCents,record.billingPeriod,record.periodCount,record.validFrom,record.validUntil,now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);
    return json({ id, ...record, active: true,rowVersion:1 }, 201, origin, env);
  }
  if (path === '/api/memberships' && req.method === 'GET') {
    const studentId=String(url.searchParams.get('studentId')||''),limit=Math.max(1,Math.min(100,Number(url.searchParams.get('limit'))||100)),offset=Math.max(0,Number(url.searchParams.get('offset'))||0);
    const {results}=await env.DB.prepare(`SELECT id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,period_count_snapshot,starts_on,ends_on,next_due_on,status,legacy_id,created_at,updated_at,row_version
      FROM memberships WHERE (?1='' OR student_id=?1) ORDER BY created_at DESC LIMIT ?2 OFFSET ?3`).bind(studentId,limit,offset).all();
    return json({items:results,limit,offset},200,origin,env);
  }
  if (path === '/api/memberships' && req.method === 'POST') {
    const b = await bodyJson(req), id = uuid(), now = nowIso(), requestId = uuid();
    if (typeof b.studentId !== 'string' || !/^[0-9a-f-]{36}$/i.test(b.studentId) || (b.planId != null && !/^[0-9a-f-]{36}$/i.test(b.planId)) || (b.startsOn && !validDate(b.startsOn)) || (b.nextDueOn && !validDate(b.nextDueOn))) return json({ error: 'INVALID_MEMBERSHIP' }, 400, origin, env);
    const student = await env.DB.prepare("SELECT id FROM students WHERE id=?1 AND lifecycle_status='active'").bind(b.studentId).first();
    if (!student) return json({ error: 'STUDENT_NOT_FOUND' }, 404, origin, env);
    let planNameSnapshot,priceCents,billingPeriod,periodCountSnapshot;
    if(b.planId){
      const plan=await env.DB.prepare('SELECT id,name,amount_cents,billing_period,period_count,valid_from,valid_until,active FROM plans WHERE id=?1').bind(b.planId).first(),today=nowIso().slice(0,10);
      if(!plan||Number(plan.active)!==1||(plan.valid_from&&plan.valid_from>today)||(plan.valid_until&&plan.valid_until<today)) return json({ error: 'PLAN_NOT_AVAILABLE' }, 409, origin, env);
      planNameSnapshot=plan.name;priceCents=Number(plan.amount_cents);billingPeriod=plan.billing_period;periodCountSnapshot=Number(plan.period_count);
    }else{
      periodCountSnapshot=b.periodCount===undefined?1:b.periodCount;
      if(typeof b.planNameSnapshot!=='string'||!b.planNameSnapshot.trim()||!cents(b.priceCents)||!['day','week','month','year','custom'].includes(b.billingPeriod)||!Number.isSafeInteger(periodCountSnapshot)||periodCountSnapshot<1||periodCountSnapshot>365) return json({error:'INVALID_MEMBERSHIP'},400,origin,env);
      planNameSnapshot=b.planNameSnapshot.trim();priceCents=b.priceCents;billingPeriod=b.billingPeriod;
    }
    const record = { studentId: b.studentId, planId: b.planId || null, planNameSnapshot,priceCents,billingPeriod,periodCountSnapshot,startsOn: b.startsOn || null, nextDueOn: b.nextDueOn || null };
    const a = auditStmt(actor, 'membership', id, 'created', requestId, null, await recordHash(record,env));
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO memberships(id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,period_count_snapshot,starts_on,ends_on,next_due_on,status,created_at,updated_at)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,?9,'active',?10,?10)`)
        .bind(id,b.studentId,b.planId||null,planNameSnapshot,priceCents,billingPeriod,periodCountSnapshot,b.startsOn||null,b.nextDueOn||null,now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);
    return json({ id, ...record, status: 'active', createdAt: now,rowVersion:1 }, 201, origin, env);
  }
  const membershipRenewMatch=path.match(/^\/api\/memberships\/([0-9a-f-]{36})\/renew$/i);
  if(membershipRenewMatch&&req.method==='POST'){
    const oldId=membershipRenewMatch[1],b=await bodyJson(req),old=await env.DB.prepare('SELECT * FROM memberships WHERE id=?1').bind(oldId).first();
    if(!old)return json({error:'NOT_FOUND'},404,origin,env);
    if(old.status!=='active')return json({error:'MEMBERSHIP_NOT_ACTIVE'},409,origin,env);
    if(!Number.isSafeInteger(b.rowVersion)||Number(old.row_version)!==b.rowVersion)return json({error:'CONFLICT',rowVersion:Number(old.row_version)},409,origin,env);
    if(typeof b.planId!=='string'||!/^[0-9a-f-]{36}$/i.test(b.planId)||(b.startsOn&&!validDate(b.startsOn))||(b.nextDueOn&&!validDate(b.nextDueOn)))return json({error:'INVALID_MEMBERSHIP'},400,origin,env);
    const today=nowIso().slice(0,10),plan=await env.DB.prepare('SELECT id,name,amount_cents,billing_period,period_count,valid_from,valid_until,active FROM plans WHERE id=?1').bind(b.planId).first();
    if(!plan||Number(plan.active)!==1||(plan.valid_from&&plan.valid_from>today)||(plan.valid_until&&plan.valid_until<today))return json({error:'PLAN_NOT_AVAILABLE'},409,origin,env);
    const id=uuid(),now=nowIso(),rid=uuid(),newRecord={studentId:old.student_id,planId:plan.id,planNameSnapshot:plan.name,priceCents:Number(plan.amount_cents),billingPeriod:plan.billing_period,periodCountSnapshot:Number(plan.period_count),startsOn:b.startsOn||null,nextDueOn:b.nextDueOn||null};
    const before=await recordHash({planId:old.plan_id,planName:old.plan_name_snapshot,priceCents:old.price_cents_snapshot,billingPeriod:old.billing_period_snapshot,periodCount:old.period_count_snapshot,nextDueOn:old.next_due_on,status:old.status},env),after=await recordHash({...newRecord,status:'ended',replacedBy:id},env),createdDigest=await recordHash(newRecord,env);
    const endedAudit=auditStmt(actor,'membership',oldId,'renewed_replaced',rid,before,after),createdAudit=auditStmt(actor,'membership',id,'created_by_renewal',uuid(),null,createdDigest);
    await env.DB.batch([
      env.DB.prepare("UPDATE memberships SET status='ended',updated_at=?1,row_version=row_version+1 WHERE id=?2 AND status='active' AND row_version=?3").bind(now,oldId,b.rowVersion),
      env.DB.prepare(`INSERT INTO memberships(id,student_id,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,period_count_snapshot,starts_on,ends_on,next_due_on,status,created_at,updated_at)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,NULL,?9,'active',?10,?10 WHERE EXISTS(SELECT 1 FROM memberships WHERE id=?11 AND status='ended' AND row_version=?12 AND updated_at=?10)`).bind(id,old.student_id,plan.id,plan.name,Number(plan.amount_cents),plan.billing_period,Number(plan.period_count),b.startsOn||null,b.nextDueOn||null,now,oldId,b.rowVersion+1),
      env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM memberships WHERE id=?4 AND status='ended' AND row_version=?10 AND updated_at=?6)`).bind(...endedAudit.args,b.rowVersion+1),
      env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM memberships WHERE id=?4 AND status='active' AND created_at=?6)`).bind(...createdAudit.args)
    ]);
    const [ended,created]=await Promise.all([env.DB.prepare('SELECT id,status,row_version FROM memberships WHERE id=?1').bind(oldId).first(),env.DB.prepare('SELECT id,status,plan_id,plan_name_snapshot,price_cents_snapshot,billing_period_snapshot,period_count_snapshot,starts_on,next_due_on,row_version FROM memberships WHERE id=?1').bind(id).first()]);
    if(!ended||ended.status!=='ended'||Number(ended.row_version)!==Number(old.row_version)+1||!created)return json({error:'CONFLICT'},409,origin,env);
    return json({id:created.id,replacedMembershipId:oldId,studentId:old.student_id,planId:created.plan_id,planNameSnapshot:created.plan_name_snapshot,priceCents:Number(created.price_cents_snapshot),billingPeriod:created.billing_period_snapshot,periodCountSnapshot:Number(created.period_count_snapshot),startsOn:created.starts_on,nextDueOn:created.next_due_on,status:created.status,rowVersion:Number(created.row_version)},201,origin,env);
  }
  const membershipMatch=path.match(/^\/api\/memberships\/([0-9a-f-]{36})$/i);
  if(membershipMatch&&req.method==='PATCH'){
    const id=membershipMatch[1],b=await bodyJson(req),old=await env.DB.prepare('SELECT * FROM memberships WHERE id=?1').bind(id).first();
    if(!old)return json({error:'NOT_FOUND'},404,origin,env);
    if(!Number.isSafeInteger(b.rowVersion)||Number(old.row_version)!==b.rowVersion)return json({error:'CONFLICT',rowVersion:old.row_version},409,origin,env);
    if(b.nextDueOn!==undefined&&b.nextDueOn!==null&&!validDate(b.nextDueOn))return json({error:'INVALID_DUE_DATE'},400,origin,env);
    if(b.status!==undefined&&!['active','paused','ended'].includes(b.status))return json({error:'INVALID_MEMBERSHIP_STATUS'},400,origin,env);
    let planId=old.plan_id,planName=old.plan_name_snapshot,price=Number(old.price_cents_snapshot),period=old.billing_period_snapshot,periodCount=Number(old.period_count_snapshot||1);
    if(b.planId!==undefined&&b.planId!==old.plan_id){
      if(b.planId===null){periodCount=b.periodCount===undefined?1:b.periodCount;if(typeof b.planNameSnapshot!=='string'||!b.planNameSnapshot.trim()||!cents(b.priceCents)||!['day','week','month','year','custom'].includes(b.billingPeriod)||!Number.isSafeInteger(periodCount)||periodCount<1||periodCount>365)return json({error:'INVALID_PLAN_SNAPSHOT'},400,origin,env);planId=null;planName=b.planNameSnapshot.trim();price=b.priceCents;period=b.billingPeriod;}
      else{const p=await env.DB.prepare('SELECT id,name,amount_cents,billing_period,period_count,valid_from,valid_until,active FROM plans WHERE id=?1').bind(b.planId).first(),today=nowIso().slice(0,10);if(!p||Number(p.active)!==1||(p.valid_from&&p.valid_from>today)||(p.valid_until&&p.valid_until<today))return json({error:'PLAN_NOT_AVAILABLE'},409,origin,env);planId=p.id;planName=p.name;price=Number(p.amount_cents);period=p.billing_period;periodCount=Number(p.period_count);}
    }
    const due=b.nextDueOn===undefined?old.next_due_on:b.nextDueOn,status=b.status||old.status,now=nowIso(),rid=uuid();
    const before=await recordHash({planId:old.plan_id,planName:old.plan_name_snapshot,priceCents:old.price_cents_snapshot,billingPeriod:old.billing_period_snapshot,periodCount:old.period_count_snapshot,nextDueOn:old.next_due_on,status:old.status},env);
    const after=await recordHash({planId,planName,priceCents:price,billingPeriod:period,periodCount,nextDueOn:due,status},env);
    const a=auditStmt(actor,'membership',id,'updated',rid,before,after);
    await env.DB.batch([
      env.DB.prepare(`UPDATE memberships SET plan_id=?1,plan_name_snapshot=?2,price_cents_snapshot=?3,billing_period_snapshot=?4,period_count_snapshot=?5,next_due_on=?6,status=?7,updated_at=?8,row_version=row_version+1 WHERE id=?9 AND row_version=?10`)
        .bind(planId,planName,price,period,periodCount,due,status,now,id,b.rowVersion),
      env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM memberships WHERE id=?4 AND row_version=?10 AND updated_at=?11)`)
        .bind(...a.args,b.rowVersion+1,now)
    ]);
    const confirmed=await env.DB.prepare("SELECT id FROM audit_log WHERE request_id=?1 AND entity_type='membership'").bind(rid).first();
    if(!confirmed)return json({error:'CONFLICT'},409,origin,env);
    const current=await env.DB.prepare('SELECT row_version FROM memberships WHERE id=?1').bind(id).first();
    return json({id,planId,planNameSnapshot:planName,priceCents:price,billingPeriod:period,periodCountSnapshot:periodCount,nextDueOn:due,status,rowVersion:current.row_version,updatedAt:now},200,origin,env);
  }
  if (path === '/api/charges' && req.method === 'GET') {
    const studentId=String(url.searchParams.get('studentId')||''),limit=Math.max(1,Math.min(100,Number(url.searchParams.get('limit'))||50)),offset=Math.max(0,Number(url.searchParams.get('offset'))||0);
    if(studentId&&!/^[0-9a-f-]{36}$/i.test(studentId))return json({error:'INVALID_STUDENT_ID'},400,origin,env);
    const {results}=await env.DB.prepare(`SELECT c.id,c.membership_id,c.period_key,c.due_on,c.amount_cents,c.status,c.created_at,c.updated_at,m.student_id,v.allocated_cents,v.balance_cents,v.calculated_status
      FROM monthly_charges c JOIN memberships m ON m.id=c.membership_id JOIN v_monthly_charge_balance v ON v.id=c.id WHERE (?1='' OR m.student_id=?1) ORDER BY c.due_on DESC LIMIT ?2 OFFSET ?3`).bind(studentId,limit,offset).all();
    return json({items:results,limit,offset},200,origin,env);
  }
  if (path === '/api/charges' && req.method === 'POST') {
    const b = await bodyJson(req), id = uuid(), now = nowIso(), requestId = uuid();
    if (typeof b.membershipId !== 'string' || !/^[0-9a-f-]{36}$/i.test(b.membershipId) || typeof b.periodKey !== 'string' || !/^(\d{4}-\d{2}|custom:[A-Za-z0-9._:-]{1,80})$/.test(b.periodKey) || !validDate(b.dueOn) || (b.amountCents!==undefined&&!cents(b.amountCents))) return json({ error: 'INVALID_CHARGE' }, 400, origin, env);
    const membership=await env.DB.prepare("SELECT id,price_cents_snapshot FROM memberships WHERE id=?1 AND status='active'").bind(b.membershipId).first();
    if (!membership) return json({ error: 'MEMBERSHIP_NOT_FOUND' }, 404, origin, env);
    const amountCents=b.amountCents===undefined?Number(membership.price_cents_snapshot):b.amountCents;
    if(!Number.isSafeInteger(amountCents)||amountCents<0||amountCents!==Number(membership.price_cents_snapshot)) return json({error:'CHARGE_AMOUNT_MUST_MATCH_MEMBERSHIP_PRICE'},409,origin,env);
    const a = auditStmt(actor, 'monthly_charge', id, 'created', requestId, null, await recordHash({ membershipId: b.membershipId, periodKey: b.periodKey, dueOn: b.dueOn, amountCents },env));
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO monthly_charges(id,membership_id,period_key,due_on,amount_cents,status,created_at,updated_at)
        VALUES(?1,?2,?3,?4,?5,'open',?6,?6) ON CONFLICT(membership_id,period_key) DO NOTHING`)
        .bind(id,b.membershipId,b.periodKey,b.dueOn,amountCents,now),
      env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM monthly_charges WHERE id=?10)`)
        .bind(...a.args,id)
    ]);
    const savedCharge=await env.DB.prepare('SELECT id,membership_id,period_key,due_on,amount_cents,status FROM monthly_charges WHERE membership_id=?1 AND period_key=?2').bind(b.membershipId,b.periodKey).first();
    if(!savedCharge)return json({error:'CHARGE_WRITE_FAILED'},409,origin,env);
    if(savedCharge.due_on!==b.dueOn||Number(savedCharge.amount_cents)!==amountCents)return json({error:'CHARGE_PERIOD_ALREADY_EXISTS'},409,origin,env);
    const duplicate=savedCharge.id!==id;
    return json({ id:savedCharge.id, membershipId:savedCharge.membership_id, periodKey:savedCharge.period_key, dueOn:savedCharge.due_on, amountCents:savedCharge.amount_cents, status:savedCharge.status, duplicate }, duplicate?200:201, origin, env);
  }

  if (path === '/api/students' && req.method === 'GET') {
    const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit')) || 50));
    const offset = Math.max(0, Number(url.searchParams.get('offset')) || 0),status=String(url.searchParams.get('status')||'nonarchived');
    if(!['active','inactive','archived','all','nonarchived'].includes(status))return json({error:'INVALID_STUDENT_STATUS'},400,origin,env);
    const { results } = await env.DB.prepare(`SELECT * FROM students WHERE (?1='all' OR (?1='nonarchived' AND lifecycle_status!='archived') OR lifecycle_status=?1)
      ORDER BY updated_at DESC LIMIT ?2 OFFSET ?3`).bind(status,limit,offset).all();
    const items = [];
    for (const r of results) items.push({ id: r.id, legacyId: r.legacy_id, status: r.lifecycle_status, rowVersion: r.row_version, createdAt: r.created_at, updatedAt: r.updated_at, ...await decryptJson(r.private_data_ciphertext, r.private_data_iv, r.id, env, r.encryption_version) });
    return json({ items, limit, offset }, 200, origin, env);
  }
  if (path === '/api/students' && req.method === 'POST') {
    const b = await bodyJson(req), id = uuid(), requestId = uuid();
    if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data) || typeof b.data.name !== 'string' || !b.data.name.trim() || b.data.name.length > 120 || (b.data.email && (typeof b.data.email!=='string' || b.data.email.length>254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(b.data.email))) || (b.data.phone && (typeof b.data.phone!=='string' || b.data.phone.length>30))) return json({ error: 'INVALID_STUDENT' }, 400, origin, env);
    const enc = await encryptJson(b.data, id, env), now = nowIso(), after = await recordHash(b.data,env);
    const a = auditStmt(actor, 'student', id, 'created', requestId, null, after);
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO students(id,lifecycle_status,private_data_ciphertext,private_data_iv,encryption_version,created_at,updated_at)
        VALUES(?1,'active',?2,?3,?4,?5,?5)`).bind(id, enc.ciphertext, enc.iv, enc.version, now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);
    return json({ id, rowVersion: 1, savedAt: now }, 201, origin, env);
  }
  const studentMatch = path.match(/^\/api\/students\/([0-9a-f-]{36})$/i);
  if (studentMatch && req.method === 'PATCH') {
    const id = studentMatch[1], b = await bodyJson(req), old = await env.DB.prepare('SELECT * FROM students WHERE id=?1').bind(id).first();
    if (!old) return json({ error: 'NOT_FOUND' }, 404, origin, env);
    if (!Number.isSafeInteger(b.rowVersion) || Number(old.row_version) !== b.rowVersion) return json({ error: 'CONFLICT', rowVersion: old.row_version }, 409, origin, env);
    if (!b.data || typeof b.data !== 'object' || Array.isArray(b.data) || (b.lifecycleStatus!==undefined&&!['active','inactive','archived'].includes(b.lifecycleStatus))) return json({ error: 'INVALID_STUDENT' }, 400, origin, env);
    const previous = await decryptJson(old.private_data_ciphertext, old.private_data_iv, id, env, old.encryption_version), merged = { ...previous, ...b.data };
    const enc = await encryptJson(merged, id, env), now = nowIso(), before = await recordHash({data:previous,lifecycleStatus:old.lifecycle_status},env), after = await recordHash({data:merged,lifecycleStatus:b.lifecycleStatus||old.lifecycle_status},env), requestId = uuid();
    const upd = env.DB.prepare(`UPDATE students SET private_data_ciphertext=?1,private_data_iv=?2,encryption_version=?3,lifecycle_status=?4,updated_at=?5,row_version=row_version+1
      WHERE id=?6 AND row_version=?7`).bind(enc.ciphertext, enc.iv, enc.version, b.lifecycleStatus||old.lifecycle_status, now, id, b.rowVersion);
    const a = auditStmt(actor, 'student', id, 'updated', requestId, before, after);
    const auditOnlyIfUpdated = env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
      SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM students WHERE id=?4 AND row_version=?10 AND updated_at=?11 AND private_data_ciphertext=?12)`)
      .bind(...a.args, b.rowVersion + 1, now, enc.ciphertext);
    await env.DB.batch([upd, auditOnlyIfUpdated]);
    const verified = await env.DB.prepare("SELECT id FROM audit_log WHERE request_id=?1 AND entity_type='student' AND entity_id=?2").bind(requestId,id).first();
    if (!verified) return json({ error: 'CONFLICT' }, 409, origin, env);
    return json({ id, rowVersion: b.rowVersion + 1, savedAt: now }, 200, origin, env);
  }
  if (studentMatch && req.method === 'GET') {
    const id = studentMatch[1], r = await env.DB.prepare('SELECT * FROM students WHERE id=?1').bind(id).first();
    if (!r) return json({ error: 'NOT_FOUND' }, 404, origin, env);
    return json({ id, status: r.lifecycle_status, rowVersion: r.row_version, ...await decryptJson(r.private_data_ciphertext, r.private_data_iv, id, env, r.encryption_version) }, 200, origin, env);
  }

  if(path==='/api/receipts'&&req.method==='POST'){
    const b=await bodyJson(req),key=String(req.headers.get('Idempotency-Key')||b.idempotencyKey||''),studentId=String(b.studentId||''),chargeId=String(b.chargeId||'');
    if(!/^[A-Za-z0-9._:-]{16,160}$/.test(key)||!/^[0-9a-f-]{36}$/i.test(studentId)||!/^[0-9a-f-]{36}$/i.test(chargeId)||!Number.isSafeInteger(b.amountCents)||b.amountCents<=0||!['pix','cash','card','transfer','other'].includes(b.method)||typeof b.receivedAt!=='string'||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?(?:Z|[+-][0-9]{2}:[0-9]{2})$/.test(b.receivedAt)||Number.isNaN(Date.parse(b.receivedAt)))return json({error:'INVALID_RECEIPT'},400,origin,env);
    const prior=await env.DB.prepare('SELECT id,student_id,amount_cents,received_at,method FROM payments WHERE idempotency_key=?1').bind(key).first();
    if(prior){
      const allocation=await env.DB.prepare('SELECT id,charge_id,amount_cents FROM payment_allocations WHERE payment_id=?1').bind(prior.id).first();
      if(prior.student_id!==studentId||Number(prior.amount_cents)!==b.amountCents||prior.received_at!==b.receivedAt||prior.method!==b.method||!allocation||allocation.charge_id!==chargeId||Number(allocation.amount_cents)!==b.amountCents)return json({error:'IDEMPOTENCY_KEY_REUSED'},409,origin,env);
      return json({id:prior.id,allocationId:allocation.id,studentId,chargeId,amountCents:b.amountCents,duplicate:true},200,origin,env);
    }
    const charge=await env.DB.prepare(`SELECT c.id,c.amount_cents,m.student_id FROM monthly_charges c JOIN memberships m ON m.id=c.membership_id WHERE c.id=?1`).bind(chargeId).first();
    if(!charge)return json({error:'CHARGE_NOT_FOUND'},404,origin,env);
    if(charge.student_id!==studentId)return json({error:'STUDENT_MISMATCH'},409,origin,env);
    const balance=await env.DB.prepare(`SELECT c.amount_cents-COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)+COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0) AS remaining FROM monthly_charges c WHERE c.id=?1`).bind(chargeId).first();
    if(!balance||Number(balance.remaining)<b.amountCents)return json({error:'CHARGE_ALLOCATION_EXCEEDS_REMAINING'},409,origin,env);
    const id=uuid(),allocationId=uuid(),now=nowIso(),requestId=uuid();
    const paymentAudit=auditStmt(actor,'payment',id,'received',requestId,null,await recordHash({studentId,amountCents:b.amountCents,receivedAt:b.receivedAt,method:b.method},env));
    const allocationAudit=auditStmt(actor,'payment_allocation',allocationId,'created',uuid(),null,await recordHash({paymentId:id,chargeId,amountCents:b.amountCents},env));
    const statements=[
      env.DB.prepare(`INSERT INTO payments(id,student_id,membership_id,amount_cents,currency,received_at,method,status,idempotency_key,recorded_by,created_at,updated_at) VALUES(?1,?2,(SELECT membership_id FROM monthly_charges WHERE id=?3),?4,'BRL',?5,?6,'received',?7,?8,?9,?9)`).bind(id,studentId,chargeId,b.amountCents,b.receivedAt,b.method,key,actor.admin_id,now),
      env.DB.prepare('INSERT INTO payment_allocations(id,payment_id,charge_id,amount_cents,idempotency_key,created_at) VALUES(?1,?2,?3,?4,?5,?6)').bind(allocationId,id,chargeId,b.amountCents,`${key}:allocation`,now),
      env.DB.prepare(paymentAudit.sql).bind(...paymentAudit.args),
      env.DB.prepare(allocationAudit.sql).bind(...allocationAudit.args),
      env.DB.prepare(`UPDATE monthly_charges SET status=CASE
        WHEN (SELECT COALESCE(SUM(pa.amount_cents),0) FROM payment_allocations pa WHERE pa.charge_id=?1)-(SELECT COALESCE(SUM(ar.amount_cents),0) FROM payment_allocation_reversals ar JOIN payment_allocations pa ON pa.id=ar.allocation_id WHERE pa.charge_id=?1)>=monthly_charges.amount_cents THEN 'paid'
        WHEN (SELECT COALESCE(SUM(pa.amount_cents),0) FROM payment_allocations pa WHERE pa.charge_id=?1)-(SELECT COALESCE(SUM(ar.amount_cents),0) FROM payment_allocation_reversals ar JOIN payment_allocations pa ON pa.id=ar.allocation_id WHERE pa.charge_id=?1)>0 THEN 'partial' ELSE 'open' END,updated_at=?2 WHERE id=?1`).bind(chargeId,now)
    ];
    try{await env.DB.batch(statements)}catch(error){
      const winner=await env.DB.prepare('SELECT id,student_id,amount_cents,received_at,method FROM payments WHERE idempotency_key=?1').bind(key).first();
      if(winner){const allocation=await env.DB.prepare('SELECT id,charge_id,amount_cents FROM payment_allocations WHERE payment_id=?1').bind(winner.id).first();if(winner.student_id===studentId&&Number(winner.amount_cents)===b.amountCents&&winner.received_at===b.receivedAt&&winner.method===b.method&&allocation?.charge_id===chargeId&&Number(allocation.amount_cents)===b.amountCents)return json({id:winner.id,allocationId:allocation.id,studentId,chargeId,amountCents:b.amountCents,duplicate:true},200,origin,env);}
      const afterFailure=await env.DB.prepare(`SELECT c.amount_cents-COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)+COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0) AS remaining FROM monthly_charges c WHERE c.id=?1`).bind(chargeId).first();
      if(!afterFailure||Number(afterFailure.remaining)<b.amountCents)return json({error:'CHARGE_ALLOCATION_EXCEEDS_REMAINING'},409,origin,env);
      throw error;
    }
    return json({id,allocationId,studentId,chargeId,amountCents:b.amountCents,duplicate:false},201,origin,env);
  }
  if (path === '/api/payments' && req.method === 'POST') {
    const b = await bodyJson(req), key = String(req.headers.get('Idempotency-Key') || b.idempotencyKey || '');
    if (!/^[A-Za-z0-9._:-]{16,160}$/.test(key) || !/^[0-9a-f-]{36}$/i.test(String(b.studentId || '')) || !Number.isSafeInteger(b.amountCents) || b.amountCents <= 0 || !['pix','cash','card','transfer','other'].includes(b.method) || typeof b.receivedAt!=='string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(b.receivedAt) || Number.isNaN(Date.parse(b.receivedAt)) || (b.externalReference!==undefined&&String(b.externalReference).length>200)) return json({ error: 'INVALID_PAYMENT' }, 400, origin, env);
    const prior = await env.DB.prepare('SELECT id,student_id,amount_cents,received_at,method FROM payments WHERE idempotency_key=?1').bind(key).first();
    if (prior) {
      const same = prior.student_id === b.studentId && Number(prior.amount_cents) === b.amountCents && prior.received_at === b.receivedAt && prior.method === b.method;
      if (!same) return json({ error: 'IDEMPOTENCY_KEY_REUSED' }, 409, origin, env);
      return json({ id: prior.id, duplicate: true, amountCents: prior.amount_cents, receivedAt: prior.received_at }, 200, origin, env);
    }
    const student = await env.DB.prepare('SELECT id FROM students WHERE id=?1 AND lifecycle_status=\'active\'').bind(b.studentId).first();
    if (!student) return json({ error: 'STUDENT_NOT_FOUND' }, 404, origin, env);
    const id = uuid(), now = nowIso(), requestId = uuid(), notes = b.notes ? await encryptJson({ notes: String(b.notes).slice(0, 1000) }, id, env) : null;
    const p = env.DB.prepare(`INSERT INTO payments(id,student_id,membership_id,amount_cents,currency,received_at,method,status,idempotency_key,external_reference,notes_ciphertext,recorded_by,created_at,updated_at)
      VALUES(?1,?2,NULL,?3,'BRL',?4,?5,'received',?6,?7,?8,?9,?10,?10) ON CONFLICT(idempotency_key) DO NOTHING`)
      .bind(id, b.studentId, b.amountCents, b.receivedAt, b.method, key, b.externalReference || null, notes ? JSON.stringify(notes) : null, actor.admin_id, now);
    const a = auditStmt(actor, 'payment', id, 'received', requestId, null, await recordHash({ id, studentId: b.studentId, amountCents: b.amountCents, receivedAt: b.receivedAt, method: b.method },env));
    const auditNewPayment = env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
      SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM payments WHERE id=?10)`)
      .bind(...a.args, id);
    await env.DB.batch([p, auditNewPayment]);
    const saved = await env.DB.prepare('SELECT id,student_id,amount_cents,received_at,method FROM payments WHERE idempotency_key=?1').bind(key).first();
    if (!saved) return json({ error: 'PAYMENT_WRITE_FAILED' }, 409, origin, env);
    const duplicate=saved.id!==id;
    if(duplicate&&(saved.student_id!==b.studentId||Number(saved.amount_cents)!==b.amountCents||saved.received_at!==b.receivedAt||saved.method!==b.method)) return json({error:'IDEMPOTENCY_KEY_REUSED'},409,origin,env);
    return json({ id: saved.id, duplicate, amountCents: saved.amount_cents, receivedAt: saved.received_at }, duplicate ? 200 : 201, origin, env);
  }
  const allocationMatch = path.match(/^\/api\/payments\/([0-9a-f-]{36})\/allocations$/i);
  if(allocationMatch&&req.method==='GET'){
    const paymentId=allocationMatch[1],payment=await env.DB.prepare('SELECT id FROM payments WHERE id=?1').bind(paymentId).first();if(!payment)return json({error:'NOT_FOUND'},404,origin,env);
    const {results}=await env.DB.prepare(`SELECT a.id,a.charge_id,a.amount_cents,a.created_at,COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar WHERE ar.allocation_id=a.id),0) AS reversed_cents
      FROM payment_allocations a WHERE a.payment_id=?1 ORDER BY a.created_at`).bind(paymentId).all();
    const {results:reversals}=await env.DB.prepare('SELECT id,amount_cents,reversed_at,created_at,reason_ciphertext FROM payment_reversals WHERE payment_id=?1 ORDER BY created_at DESC').bind(paymentId).all();
    const reversalItems=[];for(const r of reversals){let reason='';if(r.reason_ciphertext){const box=JSON.parse(r.reason_ciphertext);reason=(await decryptJson(box.ciphertext,box.iv,r.id,env,box.version)).reason||'';}reversalItems.push({id:r.id,amountCents:Number(r.amount_cents),reversedAt:r.reversed_at,createdAt:r.created_at,reason});}
    return json({items:results.map(x=>({...x,amountCents:Number(x.amount_cents),reversedCents:Number(x.reversed_cents),remainingCents:Number(x.amount_cents)-Number(x.reversed_cents)})),reversals:reversalItems},200,origin,env);
  }
  if (allocationMatch && req.method === 'POST') {
    const paymentId = allocationMatch[1], b = await bodyJson(req), chargeId = String(b.chargeId || ''), idem = String(req.headers.get('Idempotency-Key') || b.idempotencyKey || '');
    if (!/^[0-9a-f-]{36}$/i.test(chargeId) || !Number.isSafeInteger(b.amountCents) || b.amountCents <= 0 || !/^[A-Za-z0-9._:-]{16,160}$/.test(idem)) return json({ error: 'INVALID_ALLOCATION' }, 400, origin, env);
    const priorAllocation = await env.DB.prepare('SELECT id,payment_id,charge_id,amount_cents FROM payment_allocations WHERE idempotency_key=?1').bind(idem).first();
    if (priorAllocation) {
      if (priorAllocation.payment_id !== paymentId || priorAllocation.charge_id !== chargeId || Number(priorAllocation.amount_cents) !== b.amountCents) return json({ error: 'IDEMPOTENCY_KEY_REUSED' }, 409, origin, env);
      return json({ id: priorAllocation.id, paymentId, chargeId, amountCents: b.amountCents, duplicate: true }, 200, origin, env);
    }
    const duplicatePair = await env.DB.prepare('SELECT id FROM payment_allocations WHERE payment_id=?1 AND charge_id=?2').bind(paymentId,chargeId).first();
    if (duplicatePair) return json({ error: 'ALLOCATION_ALREADY_EXISTS' }, 409, origin, env);
    const payment = await env.DB.prepare('SELECT id,student_id,amount_cents FROM payments WHERE id=?1').bind(paymentId).first();
    const charge = await env.DB.prepare('SELECT c.id,c.amount_cents,m.student_id FROM monthly_charges c JOIN memberships m ON m.id=c.membership_id WHERE c.id=?1').bind(chargeId).first();
    if (!payment || !charge) return json({ error: 'PAYMENT_OR_CHARGE_NOT_FOUND' }, 404, origin, env);
    if (payment.student_id !== charge.student_id) return json({ error: 'STUDENT_MISMATCH' }, 409, origin, env);
    const paymentTotals=await env.DB.prepare(`SELECT COALESCE((SELECT SUM(amount_cents) FROM payment_allocations WHERE payment_id=?1),0) AS allocated,
      COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.payment_id=?1),0) AS reversed,
      COALESCE((SELECT SUM(amount_cents) FROM payment_reversals WHERE payment_id=?1),0) AS payment_reversed`).bind(paymentId).first();
    const chargeTotals=await env.DB.prepare(`SELECT COALESCE((SELECT SUM(amount_cents) FROM payment_allocations WHERE charge_id=?1),0) AS allocated,
      COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=?1),0) AS reversed`).bind(chargeId).first();
    if(Number(paymentTotals.allocated)-Number(paymentTotals.reversed)+b.amountCents>Number(payment.amount_cents)-Number(paymentTotals.payment_reversed)) return json({error:'PAYMENT_ALLOCATION_EXCEEDS_REMAINING'},409,origin,env);
    if(Number(chargeTotals.allocated)-Number(chargeTotals.reversed)+b.amountCents>Number(charge.amount_cents)) return json({error:'CHARGE_ALLOCATION_EXCEEDS_REMAINING'},409,origin,env);
    const id = uuid(), now = nowIso(), requestId = uuid();
    const a = auditStmt(actor, 'payment_allocation', id, 'created', requestId, null, await recordHash({ paymentId, chargeId, amountCents: b.amountCents },env));
    try{await env.DB.batch([
      env.DB.prepare('INSERT INTO payment_allocations(id,payment_id,charge_id,amount_cents,idempotency_key,created_at) VALUES(?1,?2,?3,?4,?5,?6)')
        .bind(id,paymentId,chargeId,b.amountCents,idem,now),
      env.DB.prepare(`UPDATE monthly_charges SET status=CASE
        WHEN (SELECT COALESCE(SUM(pa.amount_cents),0) FROM payment_allocations pa WHERE pa.charge_id=?1)
           - (SELECT COALESCE(SUM(ar.amount_cents),0) FROM payment_allocation_reversals ar JOIN payment_allocations pa ON pa.id=ar.allocation_id WHERE pa.charge_id=?1)>=monthly_charges.amount_cents THEN 'paid'
        WHEN (SELECT COALESCE(SUM(pa.amount_cents),0) FROM payment_allocations pa WHERE pa.charge_id=?1)
           - (SELECT COALESCE(SUM(ar.amount_cents),0) FROM payment_allocation_reversals ar JOIN payment_allocations pa ON pa.id=ar.allocation_id WHERE pa.charge_id=?1)>0 THEN 'partial' ELSE 'open' END, updated_at=?2 WHERE id=?1`).bind(chargeId,now),
      env.DB.prepare(a.sql).bind(...a.args)
    ]);}catch(error){const winner=await env.DB.prepare('SELECT id,payment_id,charge_id,amount_cents FROM payment_allocations WHERE idempotency_key=?1').bind(idem).first();if(winner&&winner.payment_id===paymentId&&winner.charge_id===chargeId&&Number(winner.amount_cents)===b.amountCents)return json({id:winner.id,paymentId,chargeId,amountCents:b.amountCents,duplicate:true},200,origin,env);return json({error:'ALLOCATION_CONFLICT'},409,origin,env);}
    return json({ id, paymentId, chargeId, amountCents: b.amountCents, duplicate:false }, 201, origin, env);
  }

  const reversalMatch = path.match(/^\/api\/payments\/([0-9a-f-]{36})\/reversals$/i);
  if (reversalMatch && req.method === 'POST') {
    const paymentId = reversalMatch[1], b = await bodyJson(req), key = String(req.headers.get('Idempotency-Key') || b.idempotencyKey || '');
    if (!/^[A-Za-z0-9._:-]{16,160}$/.test(key) || !Number.isSafeInteger(b.amountCents) || b.amountCents <= 0 || typeof b.reason !== 'string' || !b.reason.trim()) return json({ error: 'INVALID_REVERSAL' }, 400, origin, env);
    const payment = await env.DB.prepare('SELECT id,student_id,amount_cents FROM payments WHERE id=?1').bind(paymentId).first();
    if (!payment) return json({ error: 'NOT_FOUND' }, 404, origin, env);
    const allocationItems=Array.isArray(b.allocations)?b.allocations:[];
    if(allocationItems.length>50||allocationItems.some(x=>!x||!/^[0-9a-f-]{36}$/i.test(String(x.allocationId||''))||!Number.isSafeInteger(x.amountCents)||x.amountCents<=0)) return json({error:'INVALID_REVERSAL_ALLOCATIONS'},400,origin,env);
    const reversedAt=b.reversedAt||nowIso();
    if(typeof reversedAt!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/.test(reversedAt)||Number.isNaN(Date.parse(reversedAt))) return json({error:'INVALID_REVERSAL_DATE'},400,origin,env);
    const canonicalAllocations=allocationItems.map(x=>({allocationId:x.allocationId,amountCents:x.amountCents})).sort((a,b)=>a.allocationId.localeCompare(b.allocationId));
    const requestDigest=await recordHash({paymentId,amountCents:b.amountCents,reversedAt,reason:b.reason.trim(),allocations:canonicalAllocations},env);
    const prior = await env.DB.prepare('SELECT id,payment_id,amount_cents,reversed_at,request_digest FROM payment_reversals WHERE idempotency_key=?1').bind(key).first();
    if (prior) {
      if(prior.payment_id!==paymentId||Number(prior.amount_cents)!==b.amountCents||prior.request_digest!==requestDigest) return json({error:'IDEMPOTENCY_KEY_REUSED'},409,origin,env);
      return json({ id: prior.id, paymentId: prior.payment_id, amountCents: prior.amount_cents, reversedAt: prior.reversed_at, duplicate: true }, 200, origin, env);
    }
    const allocatedReversal=canonicalAllocations.reduce((sum,x)=>sum+x.amountCents,0);
    if(allocatedReversal>b.amountCents) return json({error:'REVERSAL_ALLOCATION_EXCEEDS_AMOUNT'},400,origin,env);
    const existingTotals=await env.DB.prepare(`SELECT COALESCE((SELECT SUM(amount_cents) FROM payment_reversals WHERE payment_id=?1),0) AS payment_reversed,
      COALESCE((SELECT SUM(amount_cents) FROM payment_allocations WHERE payment_id=?1),0) AS allocated,
      COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.payment_id=?1),0) AS allocation_reversed`).bind(paymentId).first();
    const unallocatedAvailable=Number(payment.amount_cents)-Number(existingTotals.payment_reversed)-(Number(existingTotals.allocated)-Number(existingTotals.allocation_reversed));
    if(allocatedReversal<Math.max(0,b.amountCents-unallocatedAvailable))return json({error:'REVERSAL_ALLOCATION_REQUIRED'},409,origin,env);
    const sum = await env.DB.prepare('SELECT COALESCE(SUM(amount_cents),0) AS total FROM payment_reversals WHERE payment_id=?1').bind(paymentId).first();
    if (Number(sum.total) + b.amountCents > Number(payment.amount_cents)) return json({ error: 'REVERSAL_EXCEEDS_NET_PAYMENT' }, 409, origin, env);
    const checked=[];
    for(const item of canonicalAllocations){
      const alloc=await env.DB.prepare('SELECT id,charge_id,amount_cents FROM payment_allocations WHERE id=?1 AND payment_id=?2').bind(item.allocationId,paymentId).first();
      if(!alloc) return json({error:'ALLOCATION_NOT_FOUND_FOR_PAYMENT'},404,origin,env);
      const previous=await env.DB.prepare('SELECT COALESCE(SUM(amount_cents),0) AS total FROM payment_allocation_reversals WHERE allocation_id=?1').bind(item.allocationId).first();
      if(Number(previous.total)+item.amountCents>Number(alloc.amount_cents)) return json({error:'ALLOCATION_OVER_REVERSED'},409,origin,env);
      checked.push({...item,chargeId:alloc.charge_id});
    }
    const id = uuid(), now = nowIso(), requestId = uuid();
    const reason = await encryptJson({ reason: b.reason.trim().slice(0, 500) }, id, env);
    const statements=[env.DB.prepare(`INSERT INTO payment_reversals(id,payment_id,amount_cents,reversed_at,reason_ciphertext,request_digest,idempotency_key,recorded_by,created_at)
      VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(idempotency_key) DO NOTHING`).bind(id,paymentId,b.amountCents,reversedAt,JSON.stringify(reason),requestDigest,key,actor.admin_id,now)];
    for(const item of checked) statements.push(env.DB.prepare(`INSERT INTO payment_allocation_reversals(id,reversal_id,allocation_id,amount_cents,idempotency_key,created_at)
      VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(idempotency_key) DO NOTHING`).bind(uuid(),id,item.allocationId,item.amountCents,`${key}:${item.allocationId}`,now));
    const a = auditStmt(actor, 'payment', paymentId, 'reversed', requestId, null, await recordHash({ reversalId: id, amountCents: b.amountCents, reversedAt, allocations:canonicalAllocations },env));
    statements.push(env.DB.prepare(`INSERT INTO audit_log(id,admin_id,entity_type,entity_id,action,occurred_at,request_id,before_digest,after_digest)
      SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE EXISTS(SELECT 1 FROM payment_reversals WHERE id=?10)`).bind(...a.args,id));
    for(const chargeId of [...new Set(checked.map(x=>x.chargeId))]) statements.push(env.DB.prepare(`UPDATE monthly_charges SET status=CASE
      WHEN (SELECT COALESCE(SUM(pa.amount_cents),0)-COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations pa2 ON pa2.id=ar.allocation_id WHERE pa2.charge_id=?1),0) FROM payment_allocations pa WHERE pa.charge_id=?1)>=monthly_charges.amount_cents THEN 'paid'
      WHEN (SELECT COALESCE(SUM(pa.amount_cents),0)-COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations pa2 ON pa2.id=ar.allocation_id WHERE pa2.charge_id=?1),0) FROM payment_allocations pa WHERE pa.charge_id=?1)>0 THEN 'partial' ELSE 'open' END,updated_at=?2 WHERE id=?1`).bind(chargeId,now));
    await env.DB.batch(statements);
    const saved = await env.DB.prepare('SELECT id,payment_id,amount_cents,reversed_at,request_digest FROM payment_reversals WHERE idempotency_key=?1').bind(key).first();
    if(!saved||saved.request_digest!==requestDigest) return json({error:'IDEMPOTENCY_KEY_REUSED'},409,origin,env);
    return json({ id: saved.id, paymentId: saved.payment_id, amountCents: saved.amount_cents, reversedAt: saved.reversed_at, duplicate: saved.id !== id }, saved.id === id ? 201 : 200, origin, env);
  }
  if (path === '/api/payments' && req.method === 'GET') {
    const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit')) || 50)), offset = Math.max(0, Number(url.searchParams.get('offset')) || 0),studentId=String(url.searchParams.get('studentId')||'');
    if(studentId&&!/^[0-9a-f-]{36}$/i.test(studentId))return json({error:'INVALID_STUDENT_ID'},400,origin,env);
    const { results } = await env.DB.prepare(`SELECT p.id,p.student_id,p.amount_cents,p.received_at,p.method,p.external_reference,p.notes_ciphertext,
      COALESCE((SELECT SUM(r.amount_cents) FROM payment_reversals r WHERE r.payment_id=p.id),0) AS reversed_cents,
      p.amount_cents-COALESCE((SELECT SUM(r.amount_cents) FROM payment_reversals r WHERE r.payment_id=p.id),0) AS net_received_cents,
      CASE WHEN p.amount_cents-COALESCE((SELECT SUM(r.amount_cents) FROM payment_reversals r WHERE r.payment_id=p.id),0)=0 THEN 'refunded'
           WHEN COALESCE((SELECT SUM(r.amount_cents) FROM payment_reversals r WHERE r.payment_id=p.id),0)>0 THEN 'partially_refunded'
           ELSE 'received' END AS status
      FROM payments p WHERE (?1='' OR p.student_id=?1) ORDER BY p.received_at DESC LIMIT ?2 OFFSET ?3`).bind(studentId,limit,offset).all();
    const items=[];for(const p of results){let notes='';if(p.notes_ciphertext){const box=JSON.parse(p.notes_ciphertext);notes=(await decryptJson(box.ciphertext,box.iv,p.id,env,box.version)).notes||'';}items.push({...p,notes});}
    return json({ items, limit, offset }, 200, origin, env);
  }

  return json({ error: 'NOT_FOUND' }, 404, origin, env);
}

export default {
  async fetch(request, env) {
    try { return await route(request, env); }
    catch (error) {
      const known = ['PAYLOAD_TOO_LARGE', 'INVALID_JSON'].includes(error?.message);
      // Do not log request bodies, secrets, student data, or cryptographic material.
      return json({ error: known ? error.message : 'INTERNAL_ERROR' }, known ? 400 : 500, request.headers.get('Origin') || '', env);
    }
  }
};
