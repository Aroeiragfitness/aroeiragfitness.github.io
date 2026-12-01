import { createHash, randomBytes, scryptSync, createCipheriv, createDecipheriv } from 'node:crypto';

const FORMAT='aroeira-d1-recovery-snapshot';
const identifiers=/^[A-Za-z_][A-Za-z0-9_]*$/;
const digest=s=>createHash('sha256').update(s).digest('hex');
const tablesIn=schema=>[...schema.matchAll(/CREATE TABLE IF NOT EXISTS\s+([A-Za-z_][A-Za-z0-9_]*)/gi)].map(m=>m[1]);
function keyFor(passphrase,salt,{n=16384,r=8,p=1}={}){
  if(typeof passphrase!=='string'||passphrase.length<20)throw new Error('Recovery passphrase must contain at least 20 characters');
  if(n!==16384||r!==8||p!==1)throw new Error('Unsupported or unsafe recovery KDF parameters');
  return scryptSync(passphrase,salt,32,{N:n,r,p,maxmem:64*1024*1024});
}
export async function exportEncryptedD1Snapshot(db,{schema,passphrase,maxPlainBytes=8*1024*1024}={}){
  if(!db||typeof schema!=='string')throw new Error('D1 database and schema are required');
  const tables=tablesIn(schema);if(!tables.length)throw new Error('No application tables found in schema');
  const records={};let serializedBytes=0;
  for(const table of tables){if(!identifiers.test(table))throw new Error('Invalid table identifier');const result=await db.prepare(`SELECT * FROM "${table}"`).all();records[table]=result.results||[];serializedBytes+=Buffer.byteLength(JSON.stringify(records[table]));if(serializedBytes>maxPlainBytes)throw new Error(`Snapshot exceeds safe in-memory limit (${maxPlainBytes} bytes); use the native Wrangler D1 export workflow instead`)}
  const payload={format:'aroeira-d1-complete-data',version:1,schema,schemaSha256:digest(schema),records};
  const clear=Buffer.from(JSON.stringify(payload));if(clear.length>maxPlainBytes)throw new Error(`Serialized snapshot exceeds safe in-memory limit (${maxPlainBytes} bytes); use the native Wrangler D1 export workflow instead`);
  const salt=randomBytes(16),iv=randomBytes(12),n=16384,r=8,p=1;
  const meta={format:FORMAT,version:1,kdf:'scrypt',n,r,p,salt:salt.toString('base64'),iv:iv.toString('base64'),schemaSha256:payload.schemaSha256,counts:Object.fromEntries(tables.map(t=>[t,records[t].length])),createdAt:new Date().toISOString()};
  const cipher=createCipheriv('aes-256-gcm',keyFor(passphrase,salt,{n,r,p}),iv);cipher.setAAD(Buffer.from(JSON.stringify(meta)));
  const ciphertext=Buffer.concat([cipher.update(clear),cipher.final()]);
  return {meta,ciphertext:ciphertext.toString('base64'),tag:cipher.getAuthTag().toString('base64')};
}
export function decryptD1Snapshot(envelope,{schema,passphrase,maxPlainBytes=8*1024*1024}={}){
  if(!envelope?.meta||envelope.meta.format!==FORMAT||envelope.meta.version!==1||envelope.meta.kdf!=='scrypt')throw new Error('Unsupported D1 recovery envelope');
  if(typeof schema!=='string'||envelope.meta.schemaSha256!==digest(schema))throw new Error('Recovery schema fingerprint mismatch');
  const m=envelope.meta;
  if(m.n!==16384||m.r!==8||m.p!==1||typeof envelope.ciphertext!=='string'||envelope.ciphertext.length>Math.ceil(maxPlainBytes*4/3)+16||typeof envelope.tag!=='string')throw new Error('Unsafe or oversized recovery envelope');
  const salt=Buffer.from(m.salt,'base64'),iv=Buffer.from(m.iv,'base64'),tag=Buffer.from(envelope.tag,'base64');
  if(salt.length!==16||iv.length!==12||tag.length!==16)throw new Error('Invalid recovery envelope parameters');
  const decipher=createDecipheriv('aes-256-gcm',keyFor(passphrase,salt,m),iv);decipher.setAAD(Buffer.from(JSON.stringify(m)));decipher.setAuthTag(tag);
  const clear=Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext,'base64')),decipher.final()]);if(clear.length>maxPlainBytes)throw new Error('Decrypted snapshot exceeds safe in-memory limit');
  const payload=JSON.parse(clear.toString());if(payload.format!=='aroeira-d1-complete-data'||payload.version!==1||payload.schemaSha256!==digest(schema)||payload.schema!==schema)throw new Error('Snapshot schema or payload mismatch');
  const tables=tablesIn(schema),expected=Object.fromEntries(tables.map(t=>[t,(payload.records[t]||[]).length]));
  if(JSON.stringify(expected)!==JSON.stringify(m.counts))throw new Error('Snapshot table counts do not match authenticated metadata');
  if(Object.keys(payload.records).some(t=>!tables.includes(t)))throw new Error('Snapshot contains an unexpected table');
  for(const [table,rows] of Object.entries(payload.records)){if(!Array.isArray(rows))throw new Error(`Invalid records for ${table}`);for(const row of rows)for(const key of Object.keys(row))if(!identifiers.test(key))throw new Error(`Invalid column name in ${table}`)}
  return payload;
}
export async function restoreD1Snapshot(db,envelope,{schema,passphrase,batchSize=30}={}){
  const payload=decryptD1Snapshot(envelope,{schema,passphrase});const tables=tablesIn(schema);
  const existing=await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all();
  const existingNames=(existing.results||[]).map(x=>x.name).filter(n=>tables.includes(n));
  if(tables.some(t=>!existingNames.includes(t)))throw new Error('Recovery target schema is incomplete; apply the matching isolated schema first');
  const populated=[];for(const t of existingNames){const row=await db.prepare(`SELECT COUNT(*) AS n FROM "${t}"`).first();if(Number(row?.n||0)>0)populated.push(t)}
  if(populated.length)throw new Error(`Refusing non-empty restore target; isolate a fresh D1 database first (${populated.join(',')})`);
  const statements=[];
  for(const table of tables){for(const row of payload.records[table]||[]){const cols=Object.keys(row);if(!cols.length)continue;statements.push(db.prepare(`INSERT INTO "${table}" (${cols.map(c=>`"${c}"`).join(',')}) VALUES (${cols.map(()=>'?').join(',')})`).bind(...cols.map(c=>row[c])));if(statements.length>=batchSize){await db.batch(statements.splice(0,batchSize))}}}
  if(statements.length)await db.batch(statements);
  // Never revive bearer sessions or single-use login challenges captured at backup time.
  await db.batch([
    db.prepare('UPDATE admin_sessions SET revoked_at=?1 WHERE revoked_at IS NULL').bind(new Date().toISOString()),
    db.prepare('DELETE FROM auth_challenges'),
    db.prepare('DELETE FROM auth_rate_limits')
  ]);
  return {ok:true,counts:envelope.meta.counts,schemaSha256:payload.schemaSha256,activeSessionsRevoked:true,ephemeralAuthenticationStateCleared:true};
}
