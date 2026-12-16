import type {
  AuditChainStatus,
  DashboardPayload,
  GovernanceReportPayload,
  SignedWebhookPreview,
  TemporalRuleItem,
} from '../types/hourglass';

const API = '/api/v1';

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(`${API}${path}`, {
    headers: {
      ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...init?.headers,
    },
    ...init,
  });
  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    try {
      const body = await resp.json();
      if (body?.detail) {
        msg = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
      }
    } catch {
      // ignore
    }
    throw new Error(msg);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  getDashboard: () => req<DashboardPayload>('/dashboard'),
  activateScenario: (slug: string) =>
    req<DashboardPayload>(`/scenarios/${slug}/activate`, { method: 'POST' }),
  resetScenario: (slug: string) =>
    req<DashboardPayload>(`/scenarios/${slug}/reset`, { method: 'POST' }),
  createLease: (payload: {
    principal: string;
    role_name: string;
    tier: string;
    ticket_id: string;
    reason: string;
    duration_minutes: number;
    allowed_actions: string[];
    allowed_resources: string[];
    allowed_cidrs: string[];
    require_mfa: boolean;
    is_break_glass?: boolean;
  }) =>
    req<DashboardPayload>('/leases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  approveLease: (leaseId: string, approver: string) =>
    req<DashboardPayload>(`/leases/${leaseId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ approver }),
    }),
  denyLease: (leaseId: string, reviewer: string, reason: string) =>
    req<DashboardPayload>(`/leases/${leaseId}/deny`, {
      method: 'POST',
      body: JSON.stringify({ reviewer, reason }),
    }),
  revokeLease: (leaseId: string, actor = 'soc.oncall@acme.io', reason?: string) =>
    req<DashboardPayload>(`/leases/${leaseId}/revoke`, {
      method: 'POST',
      body: JSON.stringify({
        actor,
        reason: reason || 'Emergency SOC kill-switch — invalidating active STS tokens',
      }),
    }),
  extendLease: (leaseId: string, approver: string, extendMinutes = 15) =>
    req<DashboardPayload>(`/leases/${leaseId}/extend`, {
      method: 'POST',
      body: JSON.stringify({
        approver,
        extend_minutes: extendMinutes,
        reason: `Co-signed +${extendMinutes}m incident window extension`,
      }),
    }),
  retroAuditLease: (leaseId: string, reviewer: string, notes: string) =>
    req<DashboardPayload>(`/leases/${leaseId}/retro-audit`, {
      method: 'POST',
      body: JSON.stringify({ reviewer, notes }),
    }),
  convertRoleZsp: (roleName: string) =>
    req<DashboardPayload>(`/roles/${encodeURIComponent(roleName)}/convert-zsp`, {
      method: 'POST',
    }),
  triageAlert: (
    alertId: number,
    payload: {
      status?: 'open' | 'investigating' | 'resolved';
      analyst_notes?: string;
      execute_kill_switch?: boolean;
    },
  ) =>
    req<DashboardPayload>(`/alerts/${alertId}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  getRules: () => req<TemporalRuleItem[]>('/rules'),
  toggleRule: (ruleId: string, enabled: boolean) =>
    req<{ rule_id: string; enabled: boolean; dashboard: DashboardPayload }>(
      `/rules/${ruleId}/toggle`,
      {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      },
    ),
  ingestEvents: (payload: string | Record<string, unknown> | Array<Record<string, unknown>>) =>
    req<{ events_ingested: number; alerts_created: number; dashboard: DashboardPayload }>(
      '/events/ingest',
      {
        method: 'POST',
        body: JSON.stringify({ payload }),
      },
    ),
  uploadEvents: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return req<{ events_ingested: number; alerts_created: number; dashboard: DashboardPayload }>(
      '/events/upload',
      { method: 'POST', body: fd },
    );
  },
  getReport: () => req<GovernanceReportPayload>('/export/report'),
  verifyAuditChain: () => req<AuditChainStatus>('/audit/verify'),
  getLeaseWebhook: (leaseId: string) =>
    req<SignedWebhookPreview>(`/leases/${encodeURIComponent(leaseId)}/webhook`),
  getAlertWebhook: (alertId: number) =>
    req<SignedWebhookPreview>(`/alerts/${alertId}/webhook`),
};
