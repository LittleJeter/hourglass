import { useEffect, useState } from 'react';
import { CheckCircle2, Code2, Copy, Lock, ShieldAlert } from 'lucide-react';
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
  const [openDiffRole, setOpenDiffRole] = useState<string | null>(null);
  const [diffTab, setDiffTab] = useState<'trust' | 'hcl'>('trust');
  const [busyRole, setBusyRole] = useState<string | null>(null);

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

  const handleConvertZsp = async (roleName: string) => {
    setBusyRole(roleName);
    try {
      const dash = await api.convertRoleZsp(roleName);
      onDashboardUpdate(dash);
      setOpenDiffRole(null);
      onNotify(`Converted ${roleName} to Zero-Standing-Privilege (JIT-Enforced)`);
    } finally {
      setBusyRole(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      <div className="stage-section-header">
        <div>
          <div className="eyebrow">ZERO-STANDING-PRIVILEGE &amp; DETECTION-AS-CODE</div>
          <h1 className="section-title">Role Bypass Ledger &amp; ZSP Conversion</h1>
        </div>
      </div>

      {/* ZSP Hairline Ledger Sheet with Actionable Trust Policy Diff & Lab Conversion */}
      <div className="ledger-sheet">
        {rolePostures.map((rp) => {
          const aligned = rp.access_model === 'jit_enforced';
          const isDiffOpen = openDiffRole === rp.role_name;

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

                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>
                    MAX TTL {rp.max_lease_minutes}M
                  </span>
                  {rp.zsp_conversion && (
                    <>
                      <button
                        type="button"
                        className="btn"
                        style={{ padding: '4px 9px', fontSize: '0.73rem' }}
                        onClick={() => setOpenDiffRole(isDiffOpen ? null : rp.role_name)}
                      >
                        <Code2 size={12} /> {isDiffOpen ? 'Hide ZSP Diff' : 'ZSP Trust & HCL Diff'}
                      </button>
                      <button
                        type="button"
                        className="btn btn-emerald"
                        style={{ padding: '4px 10px', fontSize: '0.73rem' }}
                        disabled={busyRole === rp.role_name}
                        onClick={() => void handleConvertZsp(rp.role_name)}
                      >
                        <CheckCircle2 size={12} /> Convert Role to ZSP
                      </button>
                    </>
                  )}
                </div>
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

              {isDiffOpen && rp.zsp_conversion && (
                <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <div className="seg-group">
                      <button
                        type="button"
                        className="seg-btn"
                        aria-pressed={diffTab === 'trust'}
                        onClick={() => setDiffTab('trust')}
                      >
                        BEFORE VS. ZSP TRUST JSON
                      </button>
                      <button
                        type="button"
                        className="seg-btn"
                        aria-pressed={diffTab === 'hcl'}
                        onClick={() => setDiffTab('hcl')}
                      >
                        TERRAFORM HCL
                      </button>
                    </div>
                    <button
                      type="button"
                      className="btn"
                      style={{ padding: '4px 9px', fontSize: '0.72rem' }}
                      onClick={() => {
                        const txt =
                          diffTab === 'trust'
                            ? JSON.stringify(rp.zsp_conversion!.after_trust_json, null, 2)
                            : rp.zsp_conversion!.terraform_hcl;
                        void navigator.clipboard.writeText(txt);
                        onNotify('Copied ZSP hardening policy');
                      }}
                    >
                      <Copy size={12} /> Copy ZSP Policy
                    </button>
                  </div>

                  {diffTab === 'trust' ? (
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 290px), 1fr))',
                        gap: 10,
                      }}
                    >
                      <div>
                        <div className="eyebrow" style={{ marginBottom: 4, color: 'var(--crimson)' }}>
                          CURRENT STANDING ASSUMEROLE TRUST
                        </div>
                        <pre className="code-block mono" style={{ maxHeight: 210 }}>
                          {JSON.stringify(rp.zsp_conversion.before_trust_json, null, 2)}
                        </pre>
                      </div>
                      <div>
                        <div className="eyebrow" style={{ marginBottom: 4, color: 'var(--emerald)' }}>
                          ZSP-HARDENED BROKER TRUST (MFA + LEASE TAG)
                        </div>
                        <pre className="code-block mono" style={{ maxHeight: 210 }}>
                          {JSON.stringify(rp.zsp_conversion.after_trust_json, null, 2)}
                        </pre>
                      </div>
                    </div>
                  ) : (
                    <pre className="code-block mono" style={{ maxHeight: 220 }}>
                      {rp.zsp_conversion.terraform_hcl}
                    </pre>
                  )}
                </div>
              )}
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
