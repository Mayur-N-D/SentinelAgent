import { describe, expect, it } from 'vitest';
import { metricCards } from './metrics';

describe('metricCards', () => {
  it('maps database metrics into stable dashboard cards', () => {
    expect(metricCards({
      total_incidents: 4,
      open_incidents: 1,
      critical_incidents: 1,
      total_ssh_events: 32,
      response_actions: { verified: 2 },
    })).toEqual([
      { label: 'Total incidents', value: 4 },
      { label: 'Open / investigating', value: 1 },
      { label: 'Critical', value: 1 },
      { label: 'SSH events', value: 32 },
      { label: 'Verified workflows', value: 2 },
    ]);
  });

  it('defaults missing optional workflow metrics to zero', () => {
    expect(metricCards({ total_incidents: 0, open_incidents: 0, critical_incidents: 0, total_ssh_events: 0 })[4].value).toBe(0);
  });
});
