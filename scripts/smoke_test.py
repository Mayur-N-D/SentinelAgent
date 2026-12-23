"""End-to-end smoke test against a running local SentinelAgent demo API."""
import json, os, sys, urllib.request, urllib.error
BASE=os.environ.get('SENTINEL_API_BASE','http://127.0.0.1:8000/api/v1')
def call(path, key=None, method='GET', payload=None):
    data=None if payload is None else json.dumps(payload).encode()
    headers={'Content-Type':'application/json'}
    if key: headers['X-Operator-Key']=key
    request=urllib.request.Request(BASE+path,data=data,headers=headers,method=method)
    try:
        with urllib.request.urlopen(request,timeout=10) as response:
            raw=response.read()
            return response.status,json.loads(raw) if raw and 'json' in response.headers.get('Content-Type','') else raw.decode(errors='replace')
    except urllib.error.HTTPError as exc:
        return exc.code,exc.read().decode(errors='replace')
def expect(path,key=None,method='GET',payload=None):
    status,result=call(path,key,method,payload)
    if not 200<=status<300: raise RuntimeError(f'{method} {path} returned {status}: {result}')
    return result
def main():
    health=expect('/health'); assert health['status']=='ok'
    expect('/readiness','demo-alice-key-2026')
    attack=expect('/demo/simulate-attack','demo-alice-key-2026','POST',{'scenario':'brute_force','intensity':25})
    incident=attack.get('incident')
    if not incident: raise RuntimeError('Synthetic attack did not create an incident')
    iid=incident['id']
    expect(f'/investigations/{iid}','demo-alice-key-2026','POST')
    proposal=expect(f'/response/{iid}/proposals','demo-alice-key-2026','POST',{'action':'Smoke-test source block','rationale':'Validate the simulation-only two-person response workflow.','risk':'low'})
    aid=proposal['id']
    expect(f'/response/actions/{aid}/approve','demo-bob-key-2026','POST')
    execution=expect(f'/response/actions/{aid}/execute','demo-bob-key-2026','POST')
    assert execution['execution']=='simulation_only'
    expect(f'/response/actions/{aid}/verify','demo-alice-key-2026','POST')
    reconciled=expect(f'/response/actions/{aid}/reconcile','demo-alice-key-2026','POST')
    assert reconciled['incident_status']=='contained'
    audit=expect(f'/incidents/{iid}/audit','demo-alice-key-2026')
    if not audit['valid']: raise RuntimeError('Audit hash chain validation failed')
    expect(f'/incidents/{iid}/report?format=markdown','demo-alice-key-2026')
    print('PASS: health, readiness, synthetic detection, investigation, two-person approval, simulation, verification, reconciliation, audit and report export.')
    print('Safety: all telemetry and response actions in this smoke test are simulation-only.')
if __name__=='__main__':
    try: main()
    except Exception as exc: print(f'FAIL: {exc}'); sys.exit(1)
