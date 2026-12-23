import json, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
from app.core.config import settings
from app.core.db import engine,SessionLocal
from app.models.entities import Incident
from sqlalchemy import text,select,func
checks=[]
def add(name,ok,detail): checks.append((name,bool(ok),str(detail)))
try:
    with engine.connect() as c:
        c.execute(text('SELECT 1'))
        version=c.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar_one_or_none()
    add('Database reachable',True,'connection succeeded')
    add('Alembic migration at head',bool(version),f'current revision: {version or "not applied"}')
except Exception as e:
    add('Database reachable / migration',False,str(e))
add('DEMO_MODE enabled',settings.demo_mode,'DEMO_MODE='+str(settings.demo_mode))
try:
    db=SessionLocal(); n=db.scalar(select(func.count()).select_from(Incident)); db.close()
    add('Seed incidents present',n>0,f'{n} incidents')
except Exception as e: add('Seed incidents present',False,str(e))
worker=ROOT/'runtime'/'worker_heartbeat.json'
try:
    heartbeat=json.loads(worker.read_text(encoding='utf-8'))
    age=time.time()-worker.stat().st_mtime
    add('Worker heartbeat fresh',age<20,f'{heartbeat.get("status")} · {age:.1f}s old')
except Exception as e: add('Worker heartbeat fresh',False,f'not running or unreadable: {e}')
try:
    catalogue=json.loads((ROOT/'backend'/'app'/'data'/'mitre_catalogue.json').read_text(encoding='utf-8'))
    add('MITRE reference catalogue',len(catalogue.get('techniques',[]))>=4,f"{len(catalogue.get('techniques',[]))} curated references ({catalogue.get('version')})")
except Exception as e: add('MITRE reference catalogue',False,str(e))
add('Gemini key configured',bool(settings.gemini_api_key),'Optional; local evidence analysis remains available' if not settings.gemini_api_key else 'configured')
for name,ok,detail in checks:
    label='[OK]' if ok else ('[OPTIONAL]' if name=='Gemini key configured' else '[FAIL]')
    print(f'{label} {name}: {detail}')
required=[x for x in checks if x[0]!='Gemini key configured']
if not all(x[1] for x in required): sys.exit(1)
