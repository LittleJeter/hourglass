import { useMemo, useState } from 'react';
import { ArrowUpRight, Search } from 'lucide-react';
import type { IdentityProfileItem } from '../types/hourglass';

interface IdentityProfilesPageProps {
  identities: IdentityProfileItem[];
  selectedPrincipal: string | null;
  onJumpToLease: (leaseId: string) => void;
}

const POSTURE_STAMP: Record<
  IdentityProfileItem['trust_posture'],
  { label: string; cls: string }
> = {
  shadow_bypass: { label: 'UNBROKERED SHADOW BYPASS', cls: 'tag-crimson' },
  drift_history: { label: 'SPILLOVER / DRIFT HISTORY', cls: 'tag-amber' },
  clean_track_record: { label: 'EXEMPLARY JIT TRACK RECORD', cls: 'tag-emerald' },
};

export function IdentityProfilesPage({
  identities,
  selectedPrincipal,
  onJumpToLease,
}: IdentityProfilesPageProps) {
  const [query, setQuery] = useState(selectedPrincipal ?? '');

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return identities;
    return identities.filter(
      (i) =>
        i.principal.toLowerCase().includes(q) ||
        i.standing_bypass_roles.some((r) => r.toLowerCase().includes(q)) ||
        i.lease_ids.some((l) => l.toLowerCase().includes(q)),
    );
  }, [identities, query]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      <div className="stage-section-header">
        <div>
          <div className="eyebrow">CO-SIGNER DUE DILIGENCE &amp; REQUESTER HISTORY</div>
          <h1 className="section-title">Identity Temporal Trust Profiles</h1>
        </div>

        <div style={{ position: 'relative', display: 'flex', alignItems: 'center' }}>
          <Search
            size={14}
            color="var(--muted)"
            style={{ position: 'absolute', insetInlineStart: 10, pointerEvents: 'none' }}
          />
          <input
            type="search"
            className="input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter engineer, pass ID, or role…"
            aria-label="Filter identity temporal profiles"
            style={{ paddingInlineStart: 30, width: 250 }}
          />
        </div>
      </div>

      <div className="ledger-sheet">
        {filtered.map((id) => {
          const stamp = POSTURE_STAMP[id.trust_posture];
          return (
            <div key={id.principal} className="ledger-row">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 12,
                  flexWrap: 'wrap',
                  marginBottom: 6,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <strong style={{ fontSize: '0.96rem' }}>{id.principal}</strong>
                  <span className={`tag ${stamp.cls}`}>{stamp.label}</span>
                  {id.pending_retro_audits > 0 && (
                    <span className="tag tag-crimson">
                      {id.pending_retro_audits} RETRO-AUDIT DUE
                    </span>
                  )}
                </div>

                <div
                  className="mono tabular"
                  style={{ display: 'flex', gap: 12, flexWrap: 'wrap', fontSize: '0.74rem', color: 'var(--muted)' }}
                >
                  <span>PASSES: <strong>{id.total_leases}</strong></span>
                  <span style={{ color: 'var(--emerald)' }}>COVERED: <strong>{id.covered_calls}</strong></span>
                  <span style={{ color: id.post_expiry_calls > 0 ? 'var(--crimson)' : undefined }}>
                    POST-EXPIRY: <strong>{id.post_expiry_calls}</strong>
                  </span>
                  <span style={{ color: id.scope_or_ip_escapes > 0 ? 'var(--amber)' : undefined }}>
                    ESCAPES: <strong>{id.scope_or_ip_escapes}</strong>
                  </span>
                  <span style={{ color: id.shadow_calls > 0 ? 'var(--crimson)' : undefined }}>
                    SHADOW: <strong>{id.shadow_calls}</strong>
                  </span>
                </div>
              </div>

              <div style={{ fontSize: '0.8rem', color: 'var(--muted)', marginBottom: 8 }}>
                <strong style={{ color: 'var(--text)' }}>Co-Signer Guidance:</strong>{' '}
                {id.cosigner_guidance}
              </div>

              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                {id.standing_bypass_roles.map((rn) => (
                  <span key={rn} className="tag tag-crimson mono">
                    STANDING BYPASS: {rn}
                  </span>
                ))}
                {id.lease_ids.map((lid) => (
                  <button
                    key={lid}
                    type="button"
                    className="btn"
                    style={{ padding: '2px 8px', fontSize: '0.72rem' }}
                    onClick={() => onJumpToLease(lid)}
                  >
                    PASS {lid} <ArrowUpRight size={11} />
                  </button>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
