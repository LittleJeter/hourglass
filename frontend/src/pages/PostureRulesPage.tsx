import { useEffect, useState } from 'react';
import { Copy, Lock, ShieldAlert } from 'lucide-react';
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
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      <div className="stage-section-header">
        <div>
          <div className="eyebrow">ZERO-STANDING-PRIVILEGE &amp; DETECTION-AS-CODE</div>
          <h1 className="section-title">Role Bypass Ledger &amp; Temporal Rules</h1>
        </div>
      </div>

      {/* ZSP Hairline Ledger Sheet */}
      <div className="ledger-sheet">
        {rolePostures.map((rp) => {
          const aligned = rp.access_model === 'jit_enforced';
          return (
            <div key={rp.role_arn} className="ledger-row">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 4,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong style={{ fontSize: '0.93rem' }}>{rp.role_name}</strong>
                  <span className={`tag ${aligned ? 'tag-emerald' : 'tag-crimson'}`}>
                    {aligned ? (
                      <>
                        <Lock size={11} /> JIT-Enforced
                      </>
                    ) : (
                      <>
                        <ShieldAlert size={11} /> Standing Bypass Risk
                      </>
                    )}
                  </span>
                </div>
                <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>
                  MAX TTL {rp.max_lease_minutes}M
                </span>
              </div>

              {rp.standing_principals.length > 0 && (
                <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', marginBottom: 5 }}>
                  <span style={{ fontSize: '0.74rem', color: 'var(--muted)' }}>
                    Standing trust bypasses:
                  </span>
                  {rp.standing_principals.map((sp) => (
                    <span key={sp} className="tag tag-crimson mono">
                      {sp}
                    </span>
                  ))}
                </div>
              )}

              <div style={{ fontSize: '0.79rem', color: 'var(--muted)' }}>{rp.recommended_fix}</div>
            </div>
          );
        })}
      </div>

      {/* 10 Temporal YAML/Sigma Rules Split */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 340px), 1fr))',
          gap: 16,
          alignItems: 'start',
        }}
      >
        <div className="ledger-sheet">
          {rules.map((r) => (
            <div
              key={r.id}
              className="ledger-row"
              onClick={() => setSelectedRule(r)}
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                cursor: 'pointer',
                background:
                  selectedRule?.id === r.id ? 'var(--card-alt)' : 'transparent',
              }}
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 2 }}>
                  <span className="mono" style={{ fontSize: '0.73rem', fontWeight: 700 }}>
                    {r.id}
                  </span>
                  <span className="tag mono">{r.mitre_attack.technique_id}</span>
                  {r.triggered_count > 0 && (
                    <span className="tag tag-crimson tabular">{r.triggered_count} HIT</span>
                  )}
                </div>
                <div style={{ fontWeight: 650, fontSize: '0.85rem' }}>{r.name}</div>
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
            <div className="eyebrow">
              {selectedRule.id} · {selectedRule.mitre_attack.tactic} ({selectedRule.mitre_attack.technique_id})
            </div>
            <h3 style={{ margin: '4px 0 6px', fontSize: '1rem' }}>{selectedRule.name}</h3>
            <p style={{ margin: '0 0 12px', fontSize: '0.81rem', color: 'var(--muted)' }}>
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
                  YAML
                </button>
                <button
                  type="button"
                  className="seg-btn"
                  aria-pressed={fmt === 'sigma'}
                  onClick={() => setFmt('sigma')}
                >
                  SIGMA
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
    </div>
  );
}
