import os, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/'backend'))
from app.core.config import settings
from app.core.db import Base, engine, SessionLocal
from app.models.entities import Incident, Investigation, ResponseAction, AuditEvent, SshEvent, SimulatedBlocklistEntry
from app.services.audit import append_audit
from sqlalchemy import select

def main():
    if not settings.demo_mode or settings.environment.lower() in {'prod','production'}: raise SystemExit('Refusing reset: requires DEMO_MODE=true and non-production environment.')
    Base.metadata.drop_all(engine); Base.metadata.create_all(engine)
    db=SessionLocal()
    try:
        samples=[('Historical SSH brute-force attempt','high','203.0.113.10','Repeated failed authentication attempts.'),('Credential stuffing against test service','critical','198.51.100.24','Multiple accounts targeted from one source.'),('Low-and-slow password guessing','medium','192.0.2.45','Distributed low-rate authentication failures.'),('Benign maintenance login','low','203.0.113.80','Expected administrator maintenance activity.')]
        for title,severity,ip,details in samples:
            row=Incident(title=title,severity=severity,source_ip=ip,status='resolved' if severity!='critical' else 'open',score=.92 if severity in ('high','critical') else .61,details=details);db.add(row);db.flush();db.add(Investigation(incident_id=row.id,summary=f'Historical local analysis: {details}',findings={'mitre':['T1110'],'confidence':row.score,'historical_demo_record':True}));append_audit(db,row.id,'system','demo.seeded',{'historical':True,'source':'reset_demo'});
            for n in range(8): db.add(SshEvent(source_ip=ip,username=f'history_user_{n%3}',success=(severity=='low' and n%3==0),scenario='historical_seed'))
        db.commit();print(f'Seeded {len(samples)} demonstration incidents with investigations and synthetic SSH history.')
    finally: db.close()
if __name__=='__main__': main()
