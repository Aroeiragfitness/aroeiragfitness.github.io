"""Encrypt/decrypt SQL exports for independent offline backups.

No Cloudflare connection is made here. Retain generated .agfb files outside D1
under the academy's access policy; restore output is SQL text and must remain
in a protected local directory.
"""
import argparse, base64, getpass, hashlib, json, os, sqlite3, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
MAGIC='aroeira-gfitness-d1-backup'; VERSION=2; N=2**14; R=8; P=1

def derive(passphrase,salt): return hashlib.scrypt(passphrase.encode(),salt=salt,n=N,r=R,p=P,dklen=32,maxmem=64*1024*1024)
def inspect_sql(sql_bytes):
    with tempfile.NamedTemporaryFile(suffix='.db') as f:
        con=sqlite3.connect(f.name)
        try:
            con.execute('PRAGMA foreign_keys=ON')
            con.executescript(sql_bytes.decode('utf-8'))
            integrity=con.execute('PRAGMA integrity_check').fetchone()[0]
            if integrity!='ok': raise ValueError('SQLite integrity check failed')
            fk_errors=[tuple(r) for r in con.execute('PRAGMA foreign_key_check')]
            if fk_errors: raise ValueError(f'SQLite foreign key check failed: {len(fk_errors)} violation(s)')
            names=[r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            counts={name:int(con.execute('SELECT COUNT(*) FROM "'+name.replace('"','""')+'"').fetchone()[0]) for name in names}
            financial={}
            for key,table,column in [('charges_cents','monthly_charges','amount_cents'),('payments_gross_cents','payments','amount_cents'),('reversals_cents','payment_reversals','amount_cents'),('allocations_cents','payment_allocations','amount_cents'),('allocation_reversals_cents','payment_allocation_reversals','amount_cents')]:
                if table in names:
                    financial[key]=int(con.execute(f'SELECT COALESCE(SUM("{column}"),0) FROM "{table}"').fetchone()[0])
            if 'payments_gross_cents' in financial and 'reversals_cents' in financial:
                financial['payments_net_cents']=financial['payments_gross_cents']-financial['reversals_cents']
            if 'allocations_cents' in financial and 'allocation_reversals_cents' in financial:
                financial['allocations_net_cents']=financial['allocations_cents']-financial['allocation_reversals_cents']
            schema_version=None
            if 'schema_migrations' in names:
                versions=[str(r[0]) for r in con.execute('SELECT version FROM schema_migrations ORDER BY version')]
                schema_version=versions[-1] if versions else None
            ddl='\n'.join(str(r[0] or '') for r in con.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name"))
            return {'integrity':integrity,'foreign_key_violations':0,'schema_version':schema_version,'schema_fingerprint_sha256':hashlib.sha256(ddl.encode()).hexdigest(),'record_counts':counts,'financial_totals_cents':financial}
        finally: con.close()
def validate_sql(sql_bytes): return inspect_sql(sql_bytes)['integrity']
def seal(data,passphrase,created_at=None):
    import datetime
    inspected=inspect_sql(data)
    salt=os.urandom(16); iv=os.urandom(12); key=derive(passphrase,salt)
    meta={'format':MAGIC,'version':VERSION,'kdf':'scrypt','n':N,'r':R,'p':P,'salt':base64.b64encode(salt).decode(),'iv':base64.b64encode(iv).decode(),
          'sha256':hashlib.sha256(data).hexdigest(),'created_at':created_at or datetime.datetime.now(datetime.timezone.utc).isoformat(),
          'schema_version':inspected['schema_version'],'schema_fingerprint_sha256':inspected['schema_fingerprint_sha256'],'record_counts':inspected['record_counts'],'financial_totals_cents':inspected['financial_totals_cents']}
    aad=json.dumps(meta,sort_keys=True,separators=(',',':')).encode(); cipher=AESGCM(key).encrypt(iv,data,aad)
    return json.dumps({'meta':meta,'ciphertext':base64.b64encode(cipher).decode()},sort_keys=True).encode()
def open_backup(blob,passphrase):
    box=json.loads(blob); m=box.get('meta',{})
    if m.get('format')!=MAGIC or m.get('version') not in (1,VERSION) or m.get('kdf')!='scrypt' or (m.get('n'),m.get('r'),m.get('p'))!=(N,R,P): raise ValueError('Unsupported backup envelope')
    salt=base64.b64decode(m['salt'],validate=True); iv=base64.b64decode(m['iv'],validate=True); cipher=base64.b64decode(box['ciphertext'],validate=True)
    aad=json.dumps(m,sort_keys=True,separators=(',',':')).encode(); data=AESGCM(derive(passphrase,salt)).decrypt(iv,cipher,aad)
    if hashlib.sha256(data).hexdigest()!=m['sha256']: raise ValueError('Backup integrity check failed')
    inspected=inspect_sql(data)
    if m.get('version')==VERSION and (m.get('schema_version')!=inspected['schema_version'] or m.get('schema_fingerprint_sha256')!=inspected['schema_fingerprint_sha256'] or m.get('record_counts')!=inspected['record_counts'] or m.get('financial_totals_cents')!=inspected['financial_totals_cents']): raise ValueError('Backup metadata does not match restored database')
    return data,{**m,'integrity':inspected['integrity'],'foreign_key_violations':inspected['foreign_key_violations'],'schema_version':inspected['schema_version'],'schema_fingerprint_sha256':inspected['schema_fingerprint_sha256'],'record_counts':inspected['record_counts'],'financial_totals_cents':inspected['financial_totals_cents']}
def main():
    p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
    c=sub.add_parser('create'); c.add_argument('sql_export'); c.add_argument('output')
    v=sub.add_parser('verify'); v.add_argument('backup')
    r=sub.add_parser('restore'); r.add_argument('backup'); r.add_argument('output_sql')
    a=p.parse_args()
    if a.cmd=='create':
        raw=Path(a.sql_export).read_bytes(); inspect_sql(raw); pw=getpass.getpass('Backup passphrase: '); confirm=getpass.getpass('Repeat passphrase: ')
        if len(pw)<20 or pw!=confirm: raise SystemExit('Use a matching passphrase of at least 20 characters.')
        box=seal(raw,pw); Path(a.output).write_bytes(box); _,meta=open_backup(box,pw)
        print(json.dumps({'ok':True,'bytes':len(raw),'sha256':meta['sha256'],'created_at':meta['created_at'],'schema_version':meta['schema_version'],'schema_fingerprint_sha256':meta['schema_fingerprint_sha256'],'record_counts':meta['record_counts'],'financial_totals_cents':meta['financial_totals_cents'],'encrypted_output':str(a.output)},ensure_ascii=False))
    elif a.cmd=='verify':
        raw,meta=open_backup(Path(a.backup).read_bytes(),getpass.getpass('Backup passphrase: '))
        print(json.dumps({'ok':True,'bytes':len(raw),'sha256':meta['sha256'],'created_at':meta['created_at'],'schema_version':meta['schema_version'],'schema_fingerprint_sha256':meta['schema_fingerprint_sha256'],'record_counts':meta['record_counts'],'financial_totals_cents':meta['financial_totals_cents'],'sqlite_integrity':meta['integrity'],'foreign_key_violations':meta['foreign_key_violations']},ensure_ascii=False))
    else:
        raw,meta=open_backup(Path(a.backup).read_bytes(),getpass.getpass('Backup passphrase: ')); Path(a.output_sql).write_bytes(raw)
        print(json.dumps({'ok':True,'bytes':len(raw),'sha256':meta['sha256'],'created_at':meta['created_at'],'schema_version':meta['schema_version'],'schema_fingerprint_sha256':meta['schema_fingerprint_sha256'],'record_counts':meta['record_counts'],'financial_totals_cents':meta['financial_totals_cents'],'sqlite_integrity':meta['integrity'],'foreign_key_violations':meta['foreign_key_violations'],'restored_sql':str(a.output_sql)},ensure_ascii=False))
if __name__=='__main__': main()
