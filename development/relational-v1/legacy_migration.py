"""Offline, deterministic migration core for encrypted Aroeira v1 vaults.

This module never connects to production. It only decrypts an explicitly supplied
backup file in the invoking private environment and returns normalized data plus
an encrypted archive payload. Do not print or persist the returned data unencrypted.
"""
from __future__ import annotations
import base64, hashlib, json, re, uuid
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

FORMAT = 'aroeira-gfitness-encrypted-backup'
VAULT_AAD = b'AroeiraGFitnessVault:v1'
REL_AAD = b'AroeiraRelational:v1:'
ITERATIONS = 600_000
NAMESPACE = uuid.UUID('625ce2e8-b6a6-5ad8-90ba-6f11a6443c0f')

def b64d(value: str) -> bytes:
    return base64.b64decode(value + '=' * (-len(value) % 4))
def b64e(value: bytes) -> str: return base64.b64encode(value).decode('ascii')
def parse_money_cents(value):
    if value is None or value == '': return None
    if isinstance(value, (int,float)):
        if isinstance(value,float) and not (value == value and abs(value) != float('inf')): return None
        try:
            numeric=Decimal(str(value))
            if not numeric.is_finite() or numeric.as_tuple().exponent < -2: return None
            value=format(numeric,'f')
        except InvalidOperation: return None
    if not isinstance(value,str): return None
    s=value.strip().replace('R$','').replace(' ','')
    if ',' in s: s=s.replace('.','').replace(',','.')
    if not re.fullmatch(r'\d+(?:\.\d{1,2})?',s): return None
    try: return int((Decimal(s)*100).quantize(Decimal('1')))
    except InvalidOperation: return None

def valid_iso_date(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}',value): return False
    try: datetime.strptime(value,'%Y-%m-%d'); return True
    except ValueError: return False

def decrypt_vault(path, password):
    record=json.loads(Path(path).read_text(encoding='utf-8'))
    if record.get('format')!=FORMAT or record.get('version')!=1 or record.get('kdf')!='PBKDF2-SHA256' or record.get('iterations')!=ITERATIONS:
        raise ValueError('unsupported encrypted backup format or KDF')
    salt,iv,cipher=b64d(record['salt']),b64d(record['iv']),b64d(record['ciphertext'])
    if len(salt)!=16 or len(iv)!=12 or len(cipher)<16: raise ValueError('malformed encrypted backup')
    kdf=PBKDF2HMAC(algorithm=hashes.SHA256(),length=32,salt=salt,iterations=ITERATIONS)
    key=kdf.derive(password.encode('utf-8'))
    plain=AESGCM(key).decrypt(iv,cipher,VAULT_AAD)
    data=json.loads(plain)
    if not isinstance(data.get('students'),list) or not isinstance(data.get('history'),list): raise ValueError('unsupported vault shape')
    return data, record

def encrypt_payload(value, app_key: bytes, entity_path: str):
    if len(app_key)!=32: raise ValueError('APP_DATA_KEY must be exactly 32 bytes')
    iv=__import__('os').urandom(12)
    plain=json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()
    aad=REL_AAD+entity_path.encode()
    cipher=AESGCM(app_key).encrypt(iv,plain,aad)
    return {'ciphertext':b64e(cipher),'iv':b64e(iv),'encryption_version':1,'payload_digest':hashlib.sha256(plain).hexdigest()}

def stable_id(kind, key): return str(uuid.uuid5(NAMESPACE,f'{kind}:{key}'))

def period_from_name(name):
    s=__import__('unicodedata').normalize('NFD',str(name or '').lower())
    s=''.join(c for c in s if not __import__('unicodedata').combining(c))
    if re.search(r'\b(mensal|mensalidade|mes)\b',s): return 'month'
    if re.search(r'\b(anual|ano)\b',s): return 'year'
    if re.search(r'\b(semanal|semana)\b',s): return 'week'
    if re.search(r'\b(diaria|dia)\b',s): return 'day'
    return 'custom'

def normalize_vault(data):
    if not isinstance(data,dict) or not isinstance(data.get('students'),list) or not isinstance(data.get('history'),list): raise ValueError('unsupported vault shape')
    students=[]; plans={}; memberships=[]; payments=[]; assessments=[]; archive=[]; findings=[]; seen={}; sigs={}
    for i,s in enumerate(data['students']):
        if not isinstance(s,dict): s={'legacy_value':s}
        old=str(s.get('id',f'row-{i}')); path=f'students/{old}'
        duplicate=old in seen
        uid=stable_id('student',f'{old}:duplicate:{i}' if duplicate else old)
        legacy_id=old if not duplicate else f'{old}#duplicate-{i}'
        if duplicate:
            findings.append({'severity':'review','code':'DUPLICATE_LEGACY_STUDENT_ID','source_path':path})
            path=f'{path}#duplicate-row-{i}'
        seen[old]=uid
        name=str(s.get('name',s.get('nome','')) or '').strip()
        if not name: findings.append({'severity':'blocking','code':'STUDENT_NAME_MISSING','source_path':path})
        raw_lifecycle=s.get('lifecycleStatus',s.get('lifecycle_status',s.get('active',s.get('isActive',s.get('status')))))
        if isinstance(raw_lifecycle,bool): lifecycle='active' if raw_lifecycle else 'inactive'
        elif type(raw_lifecycle) is int and raw_lifecycle in (0,1): lifecycle='active' if raw_lifecycle==1 else 'inactive'
        else:
            lifecycle_text=str(raw_lifecycle or '').strip().casefold()
            lifecycle_map={'active':'active','ativo':'active','true':'active','inativo':'inactive','inactive':'inactive','false':'inactive','archived':'archived','arquivado':'archived'}
            lifecycle=lifecycle_map.get(lifecycle_text,'active')
            if lifecycle_text not in lifecycle_map: findings.append({'severity':'review','code':'LIFECYCLE_STATUS_REQUIRES_REVIEW','source_path':path})
        students.append({'id':uid,'legacy_id':legacy_id,'lifecycle_status':lifecycle,'private_data':{
          'name':name,'email':str(s.get('email','') or '').strip(),'phone':str(s.get('phone',s.get('telefone','')) or '').strip(),
          'legacy_fields':{k:v for k,v in s.items() if k not in {'id','name','nome','email','phone','telefone','plan','plano','value','valor','due','vencimento','payment','status','paymentHistory','evaluations','gymHistory','lifecycleStatus','lifecycle_status','active','isActive'}}}})
        archive.append({'entity_type':'student','legacy_entity_id':legacy_id,'source_path':path,'payload':s})
        pname=str(s.get('plan',s.get('plano','')) or '').strip(); raw_amount=s.get('value',s.get('valor')); amount=parse_money_cents(raw_amount)
        membership=None
        if pname or amount is not None or raw_amount is not None or s.get('due') or s.get('vencimento'):
            plan_active=amount is not None and bool(pname)
            if amount is None: findings.append({'severity':'blocking','code':'PLAN_PRICE_REQUIRES_REVIEW','source_path':path})
            if not pname: findings.append({'severity':'blocking','code':'PLAN_NAME_REQUIRES_REVIEW','source_path':path})
            amount=0 if amount is None else amount
            period=period_from_name(pname)
            if period=='custom': findings.append({'severity':'review','code':'PLAN_PERIOD_REQUIRES_REVIEW','source_path':path})
            pkey=f'{pname.casefold()}|{amount}'; pid=stable_id('plan',pkey)
            plans.setdefault(pkey,{'id':pid,'legacy_name_key':pkey,'name':pname or 'Plano legado sem nome','amount_cents':amount,'billing_period':period,'period_count':1,'active':plan_active})
            mid=stable_id('membership',legacy_id)
            due=s.get('due',s.get('vencimento')); raw_due=due; due=due if valid_iso_date(due) else None
            if raw_due and due is None: findings.append({'severity':'review','code':'MEMBERSHIP_DUE_DATE_REQUIRES_REVIEW','source_path':path})
            findings.append({'severity':'review','code':'MEMBERSHIP_STATUS_REQUIRES_REVIEW','source_path':path})
            membership={'id':mid,'student_id':uid,'plan_id':pid,'plan_name_snapshot':pname or 'Plano legado sem nome','price_cents_snapshot':amount,
              'billing_period_snapshot':period,'starts_on':None,'ends_on':None,'next_due_on':due,'status':'active','legacy_id':f'membership:{legacy_id}'}
            memberships.append(membership)
        history=s.get('paymentHistory') if isinstance(s.get('paymentHistory'),list) else []
        local_sigs=set()
        for j,p in enumerate(history):
            if not isinstance(p,dict): p={'legacy_value':p}
            source=f'{path}/paymentHistory/{j}'; cents=parse_money_cents(p.get('value',p.get('amount'))); date=p.get('date')
            sig=json.dumps({'cents':cents,'date':date,'month':p.get('month','')},sort_keys=True,ensure_ascii=False)
            if sig in local_sigs: findings.append({'severity':'review','code':'POSSIBLE_DUPLICATE_PAYMENT','source_path':source})
            local_sigs.add(sig)
            archive.append({'entity_type':'payment_history','legacy_entity_id':legacy_id,'source_path':source,'payload':p})
            if cents is None or cents<=0 or not valid_iso_date(date):
                findings.append({'severity':'blocking','code':'PAYMENT_REQUIRES_REVIEW','source_path':source}); continue
            pid=stable_id('payment',f'{legacy_id}:{j}:{sig}')
            payments.append({'id':pid,'legacy_id':f'{legacy_id}:{j}','idempotency_key':f'legacy-{pid}','student_id':uid,
              'membership_id':membership['id'] if membership else None,'amount_cents':cents,'received_at':date,'method':'legacy_unknown','status':'received','source_path':source})
        for j,e in enumerate(s.get('evaluations') if isinstance(s.get('evaluations'),list) else []):
            if not isinstance(e,dict): e={'legacy_value':e}
            source=f'{path}/evaluations/{j}'; archive.append({'entity_type':'assessment_legacy_raw','legacy_entity_id':legacy_id,'source_path':source,'payload':e})
            if not valid_iso_date(e.get('date')):
                findings.append({'severity':'review','code':'ASSESSMENT_DATE_REQUIRES_REVIEW','source_path':source}); continue
            measurements={k:v for k,v in e.items() if k not in {'id','date'}}
            assessment_legacy_id=f'{legacy_id}:{e.get("id",j)}:{j}'
            assessments.append({'id':stable_id('assessment',assessment_legacy_id),'student_id':uid,'assessed_on':e['date'],'measurements':measurements,'legacy_id':assessment_legacy_id,'source_path':source})
        for j,item in enumerate(s.get('gymHistory') if isinstance(s.get('gymHistory'),list) else []):
            archive.append({'entity_type':'legacy_history','legacy_entity_id':legacy_id,'source_path':f'{path}/gymHistory/{j}','payload':item})
    archive.append({'entity_type':'legacy_root','legacy_entity_id':None,'source_path':'root/history','payload':data['history']})
    for i,key in enumerate(sorted((k for k in data if k not in {'students','history'}),key=str)):
        archive.append({'entity_type':'legacy_root_metadata','legacy_entity_id':None,'source_path':f'root/metadata/{i}','payload':{'key':key,'value':data[key]}})
    total=sum(p['amount_cents'] for p in payments)
    summary={'source_students':len(data['students']),'normalized_students':len(students),'plans':len(plans),'memberships':len(memberships),
      'valid_payments':len(payments),'valid_payment_cents':total,'assessments':len(assessments),'archived_payloads':len(archive),
      'findings':len(findings),'blocking_findings':sum(x['severity']=='blocking' for x in findings),
      'source_updated_at':data.get('lastUpdate')}
    return {'students':students,'plans':list(plans.values()),'memberships':memberships,'payments':payments,'assessments':assessments,
      'archive':archive,'findings':findings,'summary':summary}
