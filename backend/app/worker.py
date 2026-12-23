"""Lightweight local worker heartbeat; no remote commands or enforcement."""
import json, os, time
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
heartbeat=ROOT/'runtime'/'worker_heartbeat.json'
def main():
    heartbeat.parent.mkdir(parents=True,exist_ok=True)
    print('SentinelAgent demo worker started; heartbeat only. Ctrl+C to stop.')
    while True:
        data={'status':'ok','worker':'local-demo-heartbeat','updated_at':datetime.now(timezone.utc).isoformat(),'pid':os.getpid(),'simulation_only':True}
        heartbeat.write_text(json.dumps(data,indent=2),encoding='utf-8')
        time.sleep(5)
if __name__=='__main__': main()
