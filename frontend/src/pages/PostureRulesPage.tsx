import { useEffect, useState } from 'react';
import { CheckCircle2, Copy, Lock, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type {
  DashboardPayload,
  RolePostureItem,
  TemporalRuleItem,
} from '../types/hourglass';

interface PostureRulesPageProps {
  rolePostures: RolePostureItem[];
  rules: TemporalRuleItem[];
  onDashboardUpdate: (dash: DashboardPayload) => void;
  onRefreshRules: () => Promise<void>;
  onNotify: (msg: string) => void;
}

export function PostureRulesPage({
  rolePostures,
  rules,
  onDashboardUpdate,
  onRefreshRules,
  onNotify,
}: PostureRulesPageProps) {
  const [selectedRule, setSelectedRule] = useState<TemporalRuleItem | null>(rules[0] ?? null);
  const [fmt, setFmt] = useState<'yaml' | 'sigma'>('yaml');

  useEffect(() => {
    if (!selectedRule && rules.length > 0) setSelectedRule(rules[0]);
    else if (selectedRule) {
      const updated = rules.find((r) => r.id === selectedRule.id);
      if (updated) setSelectedRule(updated);
    }
  }, [rules, selectedRule]);

  const handleToggle = async (r: TemporalRuleItem) => {
    const res = await api.toggleRule(r.id, !r.enabled);
    onDashboardUpdate(res.dashboard);
    await onRefreshRules();
    onNotify(`${r.id} ${!r.enabled ? 'enabled' : 'disabled'} — activities re-evaluated`);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* Section 1: Zero-Standing-Privilege (ZSP) Role Migration Ledger */}
      <section>
        <div style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0, fontSize: '1.12rem', fontWeight: 700 }}>
            Zero-Standing-Privilege (ZSP) Role Readiness
          </h2>
          <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
            Audits whether privileged roles enforce JIT-only SessionPolicies or still carry standing human trust that can bypass Hourglass
          </div>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 310px), 1fr))',
            gap: 12,
          }}
        >
          {rolePostures.map((rp) => {
            const aligned = rp.access_model === 'jit_enforced';
            return (
              <div key={rp.role_arn} className="hg-card" style={{ padding: '15px 18px' }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 8,
                    flexWrap: 'wrap',
                    marginBottom: 6,
                  }}
                >
                  <span className={`tag ${aligned ? 'tag-emerald' : 'tag-crimson'}`}>
                    {aligned ? (
                      <>
                        <Lock size={11} /> JIT-Enforced (ZSP)
                      </>
                    ) : (
                      <>
                        <ShieldAlert size={11} /> Standing Bypass Risk
                      </>
                    )}
                  </span>
                  <span className="mono" style={{ fontSize: '0.71rem', color: 'var(--faint)' }}>
                    Max TTL {rp.max_lease_minutes}m
                  </span>
                </div>
                <div style={{ fontWeight: 680, fontSize: '0.94rem' }}>{rp.role_name}</div>
                {rp.standing_principals.length > 0 && (
                  <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', marginTop: 6 }}>
                    <span style={{ fontSize: '0.73rem', color: 'var(--muted)' }}>
                      Standing principals:
                    </span>
                    {rp.standing_principals.map((sp) => (
                      <span key={sp} className="tag tag-crimson mono">
                        {sp}
                      </span>
                    ))}
                  </div>
                )}
                <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginTop: 8 }}>
                  {aligned && (
                    <CheckCircle2
                      size={13}
                      color="var(--emerald)"
                      style={{ verticalAlign: 'text-bottom', marginInlineEnd: 5 }}
                    />
                  )}
                  {rp.recommended_fix}
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Section 2: 10 Temporal Detection-as-Code YAML & Sigma Rules */}
      <section>
        <div style={{ marginBottom: 12 }}>
          <h2 style={{ margin: 0, fontSize: '1.12rem', fontWeight: 700 }}>
            Temporal Detection-as-Code Pack (10 YAML Rules)
          </h2>
          <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>
            Toggle rules live to re-evaluate stored CloudTrail events or export portable Sigma queries
          </div>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 360px), 1fr))',
            gap: 16,
            alignItems: 'start',
          }}
        >
          <div
            className="hg-card"
            style={{ padding: 0, overflow: 'hidden' }}
          >
            {rules.map((r, idx) => (
              <div
                key={r.id}
                onClick={() => setSelectedRule(r)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  padding: '12px 16px',
                  cursor: 'pointer',
                  borderBlockEnd: idx + 1 < rules.length ? '1px solid var(--border)' : undefined,
                  background:
                    selectedRule?.id === r.id
                      ? 'color-mix(in srgb, var(--indigo) 10%, transparent)'
                      : 'transparent',
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 2 }}>
                    <span className="mono" style={{ fontSize: '0.73rem', color: 'var(--muted)' }}>
                      {r.id}
                    </span>
                    <span className="tag mono">{r.mitre_attack.technique_id}</span>
                    {r.triggered_count > 0 && (
                      <span className="tag tag-crimson tabular">
                        {r.triggered_count} hit{r.triggered_count > 1 ? 's' : ''}
                      </span>
                    )}
                  </div>
                  <div style={{ fontWeight: 630, fontSize: '0.86rem' }}>{r.name}</div>
                </div>

                <div onClick={(e) => e.stopPropagation()}>
                  <input
                    type="checkbox"
                    role="switch"
                    className="hg-switch"
                    checked={r.enabled}
                    aria-label={`Enable ${r.name}`}
                    onChange={() => void handleToggle(r)}
                  />
                </div>
              </div>
            ))}
          </div>

          {selectedRule && (
            <div className="hg-card">
              <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--faint)' }}>
                {selectedRule.id} · {selectedRule.mitre_attack.tactic} ({selectedRule.mitre_attack.technique_id})
              </div>
              <h3 style={{ margin: '4px 0 6px', fontSize: '1rem' }}>{selectedRule.name}</h3>
              <p style={{ margin: '0 0 12px', fontSize: '0.82rem', color: 'var(--muted)' }}>
                {selectedRule.description}
              </p>

              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 10,
                }}
              >
                <div className="seg-group">
                  <button
                    type="button"
                    className="seg-btn"
                    aria-pressed={fmt === 'yaml'}
                    onClick={() => setFmt('yaml')}
                  >
                    Hourglass YAML
                  </button>
                  <button
                    type="button"
                    className="seg-btn"
                    aria-pressed={fmt === 'sigma'}
                    onClick={() => setFmt('sigma')}
                  >
                    Sigma SIEM
                  </button>
                </div>

                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    void navigator.clipboard.writeText(
                      fmt === 'yaml' ? selectedRule.raw_yaml : selectedRule.sigma_yaml,
                    );
                    onNotify('Copied detection rule');
                  }}
                >
                  <Copy size={13} /> Copy
                </button>
              </div>

              <pre className="code-block mono">
                {fmt === 'yaml' ? selectedRule.raw_yaml : selectedRule.sigma_yaml}
              </pre>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
