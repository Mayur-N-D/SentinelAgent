import os
os.environ.setdefault('DATABASE_URL','sqlite://')
os.environ.setdefault('DEMO_MODE','true')
os.environ.setdefault('ENVIRONMENT','test')
from fastapi.testclient import TestClient
from app.main import app
from app.core.db import Base,engine
Base.metadata.create_all(engine)
client=TestClient(app)
def test_health(): assert client.get('/api/v1/health').json()['status']=='ok'
def test_demo_config(): assert client.get('/api/v1/demo/config').json()['demo_mode'] is True
def test_personas_gated_by_demo(): assert len(client.get('/api/v1/demo/personas').json())==4
def test_auth_rejects_missing_key(): assert client.get('/api/v1/incidents').status_code==401
def test_two_person_rule():
    alice='demo-alice-key-2026'; bob='demo-bob-key-2026'
    r=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'brute_force','intensity':20})
    assert r.status_code==200 and r.json()['incident']
    incident=r.json()['incident']['id']
    p=client.post(f'/api/v1/response/{incident}/proposals',headers={'X-Operator-Key':alice},json={'action':'Block source','rationale':'Contain suspicious SSH traffic','risk':'medium'})
    assert p.status_code==200
    same=client.post(f"/api/v1/response/actions/{p.json()['id']}/approve",headers={'X-Operator-Key':alice})
    assert same.status_code in (403,409)
    other=client.post(f"/api/v1/response/actions/{p.json()['id']}/approve",headers={'X-Operator-Key':bob})
    assert other.status_code==200
    run=client.post(f"/api/v1/response/actions/{p.json()['id']}/execute",headers={'X-Operator-Key':bob})
    assert run.status_code==200 and run.json()['execution']=='simulation_only'

def test_demo_personas_and_attack_are_demo_gated():
    from app.core.config import settings
    assert settings.demo_mode is True
    assert client.get('/api/v1/demo/personas').status_code==200

def test_response_cannot_execute_before_approval():
    alice='demo-alice-key-2026'
    r=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'credential_stuffing','intensity':15})
    incident=r.json()['incident']['id']
    p=client.post(f'/api/v1/response/{incident}/proposals',headers={'X-Operator-Key':alice},json={'action':'Disable test account','rationale':'Repeated authentication failures against account','risk':'high'})
    blocked=client.post(f"/api/v1/response/actions/{p.json()['id']}/execute",headers={'X-Operator-Key':'demo-bob-key-2026'})
    assert blocked.status_code==409

def test_simulation_ledger_and_replay():
    alice='demo-alice-key-2026'; bob='demo-bob-key-2026'
    r=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'brute_force','intensity':12})
    incident=r.json()['incident']['id']
    p=client.post(f'/api/v1/response/{incident}/proposals',headers={'X-Operator-Key':alice},json={'action':'Block source','rationale':'Contain suspicious SSH authentication attempts','risk':'medium'})
    action=p.json()['id']
    assert client.post(f'/api/v1/response/actions/{action}/approve',headers={'X-Operator-Key':bob}).status_code==200
    executed=client.post(f'/api/v1/response/actions/{action}/execute',headers={'X-Operator-Key':bob})
    assert executed.status_code==200
    actions=client.get(f'/api/v1/incidents/{incident}/response-actions',headers={'X-Operator-Key':alice}).json()
    assert actions[0]['ledger']['target_ip']=='203.0.113.44'
    replay=client.post(f'/api/v1/response/actions/{action}/replay',headers={'X-Operator-Key':alice})
    assert replay.status_code==200
    assert replay.json()['simulation_only'] is True
    assert replay.json()['intercepted'] <= replay.json()['attempted']
    verified=client.post(f"/api/v1/response/actions/{action}/verify",headers={'X-Operator-Key':alice})
    assert verified.status_code==200
    reconciled=client.post(f"/api/v1/response/actions/{action}/reconcile",headers={'X-Operator-Key':alice})
    assert reconciled.status_code==200 and reconciled.json()['incident_status']=='contained'

def test_tamper_attempt_rolls_back_without_changing_audit():
    alice='demo-alice-key-2026'; charlie='demo-charlie-key-2026'
    r=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'brute_force','intensity':12})
    incident=r.json()['incident']['id']
    before=client.get(f'/api/v1/incidents/{incident}/audit',headers={'X-Operator-Key':alice}).json()
    result=client.post(f'/api/v1/demo/audit/tamper-attempt/{incident}',headers={'X-Operator-Key':charlie})
    assert result.status_code==200
    after=client.get(f'/api/v1/incidents/{incident}/audit',headers={'X-Operator-Key':alice}).json()
    assert [x['event_type'] for x in before['events']]==[x['event_type'] for x in after['events']]
    assert before['valid'] and after['valid']

def test_metrics_are_database_backed_and_include_breakdowns():
    alice='demo-alice-key-2026'
    before=client.get('/api/v1/metrics',headers={'X-Operator-Key':alice}).json()
    result=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'brute_force','intensity':25})
    assert result.status_code==200
    after=client.get('/api/v1/metrics',headers={'X-Operator-Key':alice}).json()
    assert after['total_incidents']==before['total_incidents']+1
    assert after['total_ssh_events']==before['total_ssh_events']+25
    assert sum(after['severity_distribution'].values())==after['total_incidents']
    assert 'daily_incidents' in after and 'response_actions' in after

def test_incident_report_exports_markdown_and_csv():
    alice='demo-alice-key-2026'
    result=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'credential_stuffing','intensity':18})
    incident=result.json()['incident']['id']
    markdown=client.get(f'/api/v1/incidents/{incident}/report?format=markdown',headers={'X-Operator-Key':alice})
    assert markdown.status_code==200 and 'text/markdown' in markdown.headers['content-type']
    assert 'Incident report:' in markdown.text and 'Audit integrity' in markdown.text
    csv=client.get(f'/api/v1/incidents/{incident}/report?format=csv',headers={'X-Operator-Key':alice})
    assert csv.status_code==200 and 'text/csv' in csv.headers['content-type']
    assert 'record_type,field,value' in csv.text and 'incident' in csv.text

def test_similar_incidents_uses_local_history_fallback():
    alice='demo-alice-key-2026'
    result=client.post('/api/v1/demo/simulate-attack',headers={'X-Operator-Key':alice},json={'scenario':'brute_force','intensity':14})
    incident=result.json()['incident']['id']
    response=client.get(f'/api/v1/incidents/{incident}/similar',headers={'X-Operator-Key':alice})
    assert response.status_code==200
    assert response.json()['source']=='local_history_fallback'
    assert 'method' in response.json()

def test_readiness_and_mitre_reference_are_visible_to_operator():
    alice='demo-alice-key-2026'
    ready=client.get('/api/v1/readiness',headers={'X-Operator-Key':alice})
    assert ready.status_code==200
    assert ready.json()['mitre']['ready'] is True
    catalogue=client.get('/api/v1/mitre/techniques',headers={'X-Operator-Key':alice})
    assert catalogue.status_code==200
    assert any(x['id']=='T1110' for x in catalogue.json()['techniques'])
