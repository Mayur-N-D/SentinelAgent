import { useEffect, useState } from 'react';

type Playbook = {
  id: string;
  name: string;
  description: string;
  risk: string;
  requires_approval: boolean;
  trigger_conditions: string[];
  expected_verification: string;
  steps: { step_no: number; action: string; title: string }[];
  match_score?: number;
  match_reasons?: string[];
};

type Execution = {
  id: string;
  playbook_id: string;
  playbook_name: string;
  incident_id: string;
  status: string;
  risk: string;
  requires_approval: boolean;
  current_step: number;
  total_steps: number;
  step_results: {
    step_no: number;
    title: string;
    status: string;
    verification: string;
    timestamp: string;
  }[];
  proposed_by: string;
  approved_by?: string | null;
  created_at: string;
};

export function PlaybooksPanel({
  apiKey,
  role,
  operatorId,
  selectedIncident,
  onNotice,
}: {
  apiKey: string;
  role: string;
  operatorId: string;
  selectedIncident: { id: string; title: string } | null;
  onNotice: (msg: string) => void;
}) {
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [recommended, setRecommended] = useState<Playbook[]>([]);
  const [executions, setExecutions] = useState<Execution[]>([]);

  const load = async () => {
    const headers = { 'X-Operator-Key': apiKey };
    try {
      const [pbs, exs] = await Promise.all([
        fetch('/api/v1/playbooks', { headers }).then((r) => r.json()),
        fetch('/api/v1/playbooks/executions', { headers }).then((r) => r.json()),
      ]);
      setPlaybooks(pbs);
      setExecutions(exs);
      if (selectedIncident) {
        const recs = await fetch(
          `/api/v1/incidents/${selectedIncident.id}/playbooks/recommended`,
          { headers }
        ).then((r) => r.json());
        setRecommended(recs);
      } else {
        setRecommended([]);
      }
    } catch {
      // Ignore transient errors
    }
  };

  useEffect(() => {
    if (apiKey) load();
  }, [apiKey, selectedIncident?.id]);

  const callAction = async (path: string, successMsg: string) => {
    try {
      const r = await fetch('/api/v1' + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Operator-Key': apiKey },
      });
      const data = await r.json();
      if (!r.ok) throw new Error(data.detail || r.statusText);
      onNotice(successMsg);
      await load();
    } catch (e: any) {
      onNotice(e.message);
    }
  };

  return (
    <div className="playbooks-tab">
      <section className="panel">
        <div className="panelhead">
          <h2>Recommended Playbooks</h2>
          <span className="muted">
            {selectedIncident ? selectedIncident.title : 'Select an incident to see recommendations'}
          </span>
        </div>
        {!selectedIncident ? (
          <p className="muted">Select an incident in Incidents &amp; Response to get automated playbook recommendations.</p>
        ) : recommended.length === 0 ? (
          <p className="muted">No specific playbook matched this incident.</p>
        ) : (
          <div className="pb-grid">
            {recommended.map((pb) => (
              <div className="pb-card" key={pb.id}>
                <div className="pb-head">
                  <b>{pb.name}</b>
                  <span className={`severity ${pb.risk}`}>{pb.risk}</span>
                </div>
                <small className="muted">{pb.match_reasons?.join(' · ')}</small>
                <button
                  type="button"
                  disabled={!['analyst', 'admin'].includes(role)}
                  onClick={() =>
                    callAction(
                      `/incidents/${selectedIncident.id}/playbooks/${pb.id}/propose`,
                      `Proposed playbook: ${pb.name}`
                    )
                  }
                >
                  Propose Playbook
                </button>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Playbook Executions &amp; History (Simulation Only)</h2>
        {executions.length === 0 ? (
          <p className="muted">No playbook executions yet.</p>
        ) : (
          <div className="pb-exec-list">
            {executions.map((ex) => (
              <article className="action" key={ex.id}>
                <div className="pb-head">
                  <b>{ex.playbook_name}</b>
                  <span className={`severity ${ex.risk}`}>{ex.status.toUpperCase()}</span>
                </div>
                <small className="muted">
                  Progress: {ex.current_step}/{ex.total_steps} steps · proposed by {ex.proposed_by}
                  {ex.approved_by ? ` · approved by ${ex.approved_by}` : ''}
                </small>
                <div className="actions">
                  {ex.status === 'pending_approval' &&
                    ['approver', 'admin'].includes(role) &&
                    ex.proposed_by !== operatorId && (
                      <button
                        type="button"
                        onClick={() =>
                          callAction(`/playbooks/executions/${ex.id}/approve`, 'Playbook execution approved')
                        }
                      >
                        Approve
                      </button>
                    )}
                  {ex.status === 'approved' && ['approver', 'admin'].includes(role) && (
                    <button
                      type="button"
                      onClick={() =>
                        callAction(
                          `/playbooks/executions/${ex.id}/execute`,
                          'Playbook executed (simulation only)'
                        )
                      }
                    >
                      Execute (Simulated)
                    </button>
                  )}
                </div>
                {ex.step_results?.length > 0 && (
                  <ul className="pb-steps">
                    {ex.step_results.map((st) => (
                      <li key={st.step_no}>
                        ✓ Step {st.step_no}: {st.title} — <small>{st.verification}</small>
                      </li>
                    ))}
                  </ul>
                )}
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <h2>Predefined Playbooks ({playbooks.length})</h2>
        <div className="pb-grid">
          {playbooks.map((pb) => (
            <div className="pb-card" key={pb.id}>
              <div className="pb-head">
                <b>{pb.name}</b>
                <span className={`severity ${pb.risk}`}>{pb.risk}</span>
              </div>
              <p className="muted">{pb.description}</p>
              <small>
                Approval: {pb.requires_approval ? 'Required' : 'Auto-approved'} · {pb.steps.length} steps
              </small>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
