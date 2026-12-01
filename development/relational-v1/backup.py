"""Encrypt/decrypt SQLite SQL exports for offline, independent backups.

This does not call Cloudflare or production. Supply an export generated separately,
then retain the .agfb file outside the D1 account under the academy's access policy.
"""
import argparse, base64, getpass, hashlib, json, os, sqlite3, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
MAGIC='aroeira-gfitness-d1-backup'; VERSION=1; N=2**14; R=8; P=1

def derive(passphrase,salt): return hashlib.scrypt(passphrase.encode(),salt=salt,n=N,r=R,p=P,dklen=32,maxmem=64*1024*1024)
def seal(data,passphrase,created_at=None):
 import datetime
 salt=os.urandom(16); iv=os.urandom(12); key=derive(passphrase,salt)
 meta={'format':MAGIC,'version':VERSION,'kdf':'scrypt','n':N,'r':R,'p':P,'salt':base64.b64encode(salt).decode(),'iv':base64.b64encode(iv).decode(),'sha256':hashlib.sha256(data).hexdigest(),'created_at':created_at or datetime.datetime.now(datetime.timezone.utc).isoformat()}
 aad=json.dumps(meta,sort_keys=True,separators=(',',':')).encode(); cipher=AESGCM(key).encrypt(iv,data,aad)
 return json.dumps({'meta':meta,'ciphertext':base64.b64encode(cipher).decode()},sort_keys=True).encode()
def open_backup(blob,passphrase):
 box=json.loads(blob); m=box.get('meta',{})
 if m.get('format')!=MAGIC or m.get('version')!=VERSION or m.get('kdf')!='scrypt' or (m.get('n'),m.get('r'),m.get('p'))!=(N,R,P): raise ValueError('Unsupported backup envelope')
 salt=base64.b64decode(m['salt']); iv=base64.b64decode(m['iv']); cipher=base64.b64decode(box['ciphertext'])
 aad=json.dumps(m,sort_keys=True,separators=(',',':')).encode()
 data=AESGCM(derive(passphrase,salt)).decrypt(iv,cipher,aad)
 if hashlib.sha256(data).hexdigest()!=m['sha256']: raise ValueError('Backup integrity check failed')
 return data,m

def validate_sql(sql_bytes):
 with tempfile.NamedTemporaryFile(suffix='.db') as f:
  con=sqlite3.connect(f.name)
  try:
   con.executescript(sql_bytes.decode('utf-8'))
   result=con.execute('PRAGMA integrity_check').fetchone()[0]
   if result!='ok': raise ValueError('SQLite integrity check failed')
   return result
  finally: con.close()
def main():
 p=argparse.ArgumentParser(); sub=p.add_subparsers(dest='cmd',required=True)
 c=sub.add_parser('create'); c.add_argument('sql_export'); c.add_argument('output')
 v=sub.add_parser('verify'); v.add_argument('backup')
 r=sub.add_parser('restore'); r.add_argument('backup'); r.add_argument('output_sql')
 a=p.parse_args()
 if a.cmd=='create':
  raw=Path(a.sql_export).read_bytes(); validate_sql(raw); pw=getpass.getpass('Backup passphrase: '); confirm=getpass.getpass('Repeat passphrase: ')
  if len(pw)<20 or pw!=confirm: raise SystemExit('Use a matching passphrase of at least 20 characters.')
  Path(a.output).write_bytes(seal(raw,pw)); print(json.dumps({'ok':True,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'encrypted_output':str(a.output)}))
 elif a.cmd=='verify':
  raw,_=open_backup(Path(a.backup).read_bytes(),getpass.getpass('Backup passphrase: ')); print(json.dumps({'ok':True,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'sqlite_integrity':validate_sql(raw)}))
 else:
  raw,_=open_backup(Path(a.backup).read_bytes(),getpass.getpass('Backup passphrase: ')); validate_sql(raw); Path(a.output_sql).write_bytes(raw); print(json.dumps({'ok':True,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'restored_sql':str(a.output_sql)}))
if __name__=='__main__': main()
