import json, sqlite3, sys
payload=json.load(sys.stdin)
path=payload['db']
con=sqlite3.connect(path, timeout=10)
con.row_factory=sqlite3.Row
con.execute('PRAGMA foreign_keys=ON')
def run(sql,args=()):
 cur=con.execute(sql,args); rows=[dict(r) for r in cur.fetchall()] if cur.description else []
 return {'rows':rows,'changes':cur.rowcount if cur.rowcount>=0 else 0,'lastRowId':cur.lastrowid}
try:
 op=payload['op']
 if op=='init':
  con.executescript(payload['schema']); con.commit(); out={'ok':True}
 elif op=='batch':
  out=[]
  try:
   con.execute('BEGIN IMMEDIATE')
   for i,item in enumerate(payload['statements']):
    try: out.append(run(item['sql'],item.get('args',[])))
    except Exception as e: raise RuntimeError(f"BATCH_STATEMENT_{i}: {e}; SQL={item['sql']}")
   con.commit()
  except Exception:
   con.rollback(); raise
 elif op=='execute':
  result=run(payload['sql'],payload.get('args',[])); con.commit(); out=result
 else: raise ValueError('unsupported bridge op')
 print(json.dumps({'ok':True,'result':out}))
except Exception as e:
 print(json.dumps({'ok':False,'error':str(e)}))
 sys.exit(2)
finally: con.close()
