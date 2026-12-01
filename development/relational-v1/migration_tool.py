"""Stage a legacy encrypted vault into an encrypted relational-import bundle.
Never connects to Cloudflare or production and never writes plaintext to disk.
"""
import argparse, base64, getpass, hashlib, json, os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from legacy_migration import decrypt_vault, normalize_vault

def stage(backup_path,password,app_key_b64,output_path,source_revision=None):
 source_bytes=Path(backup_path).read_bytes(); source_digest=hashlib.sha256(source_bytes).hexdigest()
 data,envelope=decrypt_vault(backup_path,password); normalized=normalize_vault(data)
 appkey=base64.b64decode(app_key_b64)
 if len(appkey)!=32: raise ValueError('APP_DATA_KEY must decode to exactly 32 bytes')
 # The entire normalized bundle, including archival legacy payloads and findings,
 # is encrypted as one staging envelope. It is not sent to a production endpoint.
 iv=os.urandom(12); aad=b'AroeiraRelationalMigration:v1:'+source_digest.encode()
 payload={'source_format':envelope['format'],'source_revision':source_revision or envelope.get('cloudRevision'),
   'source_updated_at':normalized['summary']['source_updated_at'],'source_digest':source_digest,'normalized':normalized}
 cipher=AESGCM(appkey).encrypt(iv,json.dumps(payload,ensure_ascii=False,separators=(',',':')).encode(),aad)
 box={'format':'aroeira-relational-migration-bundle','version':1,'algorithm':'AES-256-GCM','source_digest':source_digest,
      'iv':base64.b64encode(iv).decode(),'ciphertext':base64.b64encode(cipher).decode()}
 Path(output_path).write_text(json.dumps(box,separators=(',',':')),encoding='utf-8')
 return {'ok':True,'source_digest':source_digest,'source_revision':payload['source_revision'],'summary':normalized['summary'],'encrypted_bundle_bytes':Path(output_path).stat().st_size}

def main():
 p=argparse.ArgumentParser(); p.add_argument('backup'); p.add_argument('output_bundle'); p.add_argument('--source-revision',help='Cloudflare vault revision captured immediately before backup'); a=p.parse_args()
 password=getpass.getpass('Legacy cofre password: ')
 key=os.environ.get('APP_DATA_KEY')
 if not key: raise SystemExit('APP_DATA_KEY is required in the private environment; do not paste it into chat.')
 report=stage(a.backup,password,key,a.output_bundle,a.source_revision)
 print(json.dumps(report,ensure_ascii=False,indent=2))
if __name__=='__main__': main()
