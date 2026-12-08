export type LeaseStatus = 'pending' | 'active' | 'expired' | 'revoked' | 'denied';

export type TemporalVerdict =
  | 'COVERED_BY_LEASE'
  | 'POST_EXPIRY_DRIFT'
  | 'PRE_ACTIVATION_CALL'
  | 'SCOPE_VIOLATION'
  | 'CONTEXT_DRIFT'
  | 'UNAPPROVED_SHADOW_ADMIN';

export interface LeaseAuditItem {
  action: string;
  actor: string;
  at: string;
  note: string;
}

export interface LeasePass {
  lease_id: string;
  principal: string;
  role_name: string;
  role_arn: string;
  account_id: string;
  tier: 'tier0_prod' | 'prod_scoped' | 'staging';
  status: LeaseStatus;
  ticket_id: string;
  reason: string;
  requested_by: string;
  approved_by: string | null;
  duration_minutes: number;
  allowed_actions: string[];
  allowed_resources: string[];
  allowed_cidrs: string[];
  require_mfa: boolean;
  requested_at: string;
  starts_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  revocation_reason: string | null;
  remaining_seconds: number;
  session_policy_json: Record<string, unknown> | null;
  assume_role_cli: string | null;
  revoke_policy_json: Record<string, unknown> | null;
  kill_switch_cli: string | null;
  audit_trail: LeaseAuditItem[];
}

export interface ReconciledActivity {
  event_id: string;
  event_time: string;
  principal: string;
  role_name: string;
  role_arn: string;
  account_id: string;
  action: string;
  resource_arn: string;
  source_ip: string | null;
  user_agent: string | null;
  mfa_authenticated: boolean | null;
  session_issued_at: string | null;
  read_only: boolean;
  verdict: TemporalVerdict;
  verdict_reason: string;
  context_assurance: 'verified' | 'unverified_context';
  matched_lease_id: string | null;
  delta_seconds: number;
  raw_event: Record<string, unknown>;
}

export interface ViolationAlertItem {
  id: number;
  event_id: string;
  lease_id: string | null;
  rule_id: string;
  rule_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  verdict: TemporalVerdict;
  mitre_tactic: string;
  mitre_technique: string;
  principal: string;
  role_name: string;
  role_arn: string;
  action: string;
  resource_arn: string;
  delta_seconds: number;
  summary: string;
  remediation_cli: string;
  status: 'open' | 'investigating' | 'resolved';
  analyst_notes: string;
  actions_taken: Array<{ action: string; actor: string; at: string; detail: string }>;
  event_time: string;
  event_detail?: ReconciledActivity;
}

export interface RolePostureItem {
  role_arn: string;
  role_name: string;
  account_id: string;
  tier: string;
  access_model: 'jit_enforced' | 'standing_bypass_risk';
  standing_principals: string[];
  max_lease_minutes: number;
  requires_dual_control: boolean;
  recommended_fix: string;
}

export interface SwimlaneTrack {
  track_id: string;
  principal: string;
  role_name: string;
  has_violation: boolean;
  leases: LeasePass[];
  events: ReconciledActivity[];
}

export interface DashboardPayload {
  now: string;
  scenario: {
    active_slug: string;
    name: string;
    description: string;
    available: Array<{
      slug: string;
      name: string;
      description: string;
      is_active: boolean;
    }>;
  };
  kpis: {
    active_leases: number;
    pending_requests: number;
    expired_or_revoked: number;
    open_violations: number;
    post_expiry_calls: number;
    shadow_admin_calls: number;
    scope_or_context_escapes: number;
    covered_calls: number;
    zsp_enforced_roles: number;
    standing_bypass_roles: number;
    active_rules: number;
    total_rules: number;
  };
  swimlane: {
    window_start: string;
    window_end: string;
    now: string;
    tracks: SwimlaneTrack[];
  };
  leases: LeasePass[];
  alerts: ViolationAlertItem[];
  activities: ReconciledActivity[];
  role_postures: RolePostureItem[];
  invariants: Array<{ name: string; detail: string }>;
  unmodeled_boundaries: Array<{ area: string; detail: string }>;
}

export interface TemporalRuleItem {
  id: string;
  name: string;
  description: string;
  severity: string;
  enabled: boolean;
  enabled_by_default: boolean;
  mitre_attack: {
    tactic: string;
    technique_id: string;
    technique_name: string;
  };
  rationale: string;
  false_positives: string[];
  response_steps: string[];
  raw_yaml: string;
  sigma_yaml: string;
  triggered_count: number;
}

export interface GovernanceReportPayload {
  filename_base: string;
  generated_at: string;
  markdown: string;
  json_report: Record<string, unknown>;
}
