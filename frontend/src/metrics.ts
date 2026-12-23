export type Metrics = {
  total_incidents: number;
  open_incidents: number;
  critical_incidents: number;
  total_ssh_events: number;
  response_actions?: { verified?: number };
};

export function metricCards(metrics: Metrics) {
  return [
    { label: 'Total incidents', value: metrics.total_incidents },
    { label: 'Open / investigating', value: metrics.open_incidents },
    { label: 'Critical', value: metrics.critical_incidents },
    { label: 'SSH events', value: metrics.total_ssh_events },
    { label: 'Verified workflows', value: metrics.response_actions?.verified ?? 0 },
  ];
}
