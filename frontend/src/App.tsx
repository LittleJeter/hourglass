import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Copy,
  Download,
  FileText,
  Link2,
  Moon,
  Plus,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Ticket,
  UploadCloud,
  Users,
  X,
} from 'lucide-react';
import { api } from './api/client';
import { ChronometerDial } from './components/ChronometerDial';
import { RequestLeaseDialog } from './components/RequestLeaseDialog';
import { TemporalSwimlane } from './components/TemporalSwimlane';
import { WalletLeaseCard } from './components/WalletLeaseCard';
import { IdentityProfilesPage } from './pages/IdentityProfilesPage';
import { PostureRulesPage } from './pages/PostureRulesPage';
import { ReplayPage } from './pages/ReplayPage';
import { ViolationsPage } from './pages/ViolationsPage';
import type {
  AuditChainStatus,
  DashboardPayload,
  GovernanceReportPayload,
  TemporalRuleItem,
} from './types/hourglass';
import { formatUtcClock } from './utils/duration';

type ViewTab = 'passes' | 'violations' | 'identities' | 'posture' | 'replay';
type Scheme = 'light' | 'dark';

function readScheme(): Scheme {
  try {
    const s = localStorage.getItem('hourglass-color-scheme');
    if (s === 'dark') return 'dark';
  } catch {}
  return 'light';
}

function applyScheme(next: Scheme) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.setAttribute('content', next);
  try {
    localStorage.setItem('hourglass-color-scheme', next);
  } catch {}
}

export function App() {
  const [view, setView] = useState<ViewTab>('passes');
  const [dashboard, setDashboard] = useState<DashboardPayload | null>(null);
  const [rules, setRules] = useState<TemporalRuleItem[]>([]);
  const [highlightedLeaseId, setHighlightedLeaseId] = useState<string | null>(null);
  const [selectedIdentity, setSelectedIdentity] = useState<string | null>(null);
  const [requestOpen, setRequestOpen] = useState(false);

  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  const paletteRef = useRef<HTMLDialogElement>(null);

  const [reportOpen, setReportOpen] = useState(false);
  const [reportFmt, setReportFmt] = useState<'markdown' | 'json'>('markdown');
  const [reportData, setReportData] = useState<GovernanceReportPayload | null>(null);
  const reportRef = useRef<HTMLDialogElement>(null);

  const [chainOpen, setChainOpen] = useState(false);
  const [chainData, setChainData] = useState<AuditChainStatus | null>(null);
  const chainRef = useRef<HTMLDialogElement>(null);

  const [scheme, setScheme] = useState<Scheme>(() => readScheme());
  const [toast, setToast] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const notify = useCallback((msg: string) => setToast(msg), []);

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3600);
    return () => clearTimeout(t);
  }, [toast]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    const dlg = paletteRef.current;
    if (!dlg) return;
    if (paletteOpen && !dlg.open) {
      setPaletteQuery('');
      dlg.showModal();
    } else if (!paletteOpen && dlg.open) dlg.close();
  }, [paletteOpen]);

  useEffect(() => {
    const dlg = reportRef.current;
    if (!dlg) return;
    if (reportOpen && !dlg.open) dlg.showModal();
    else if (!reportOpen && dlg.open) dlg.close();
  }, [reportOpen]);

  useEffect(() => {
    const dlg = chainRef.current;
    if (!dlg) return;
    if (chainOpen && !dlg.open) dlg.showModal();
    else if (!chainOpen && dlg.open) dlg.close();
  }, [chainOpen]);

  const refreshRules = useCallback(async () => {
    const rs = await api.getRules();
    setRules(rs);
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      setError(null);
      const [dash, rs] = await Promise.all([api.getDashboard(), api.getRules()]);
      setDashboard(dash);
      setRules(rs);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Hourglass API');
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleOpenReport = async () => {
    const rep = await api.getReport();
    setReportData(rep);
    setReportOpen(true);
  };

  const handleVerifyChain = async () => {
    const verified = await api.verifyAuditChain();
    setChainData(verified);
    setChainOpen(true);
    notify(
      verified.valid
        ? `SHA-256 ledger verified (${verified.entry_count} blocks intact)`
        : `Tamper alert at block #${verified.broken_at_seq}`,
    );
  };

  const handleDownloadReport = () => {
    if (!reportData) return;
    const isMd = reportFmt === 'markdown';
    const text = isMd
      ? reportData.markdown
      : JSON.stringify(reportData.json_report, null, 2);
    const blob = new Blob([text], {
      type: isMd ? 'text/markdown;charset=utf-8' : 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${reportData.filename_base}.${isMd ? 'md' : 'json'}`;
    a.click();
    URL.revokeObjectURL(url);
    notify(`Downloaded ${a.download}`);
  };

  const toggleScheme = () => {
    const next: Scheme = scheme === 'light' ? 'dark' : 'light';
    setScheme(next);
    applyScheme(next);
    notify(`Paper stock: ${next === 'light' ? 'Archival Daylight' : 'Obsidian Ink'}`);
  };

  const kpis = dashboard?.kpis;

  const paletteItems = [
    {
      id: 'new-lease',
      group: 'Action',
      label: 'Issue New Scoped JIT Access Ticket',
      run: () => setRequestOpen(true),
    },
    {
      id: 'verify-chain',
      group: 'Audit',
      label: 'Verify SHA-256 Tamper-Evident Lease Audit Chain',
      run: () => void handleVerifyChain(),
    },
    {
      id: 'export-report',
      group: 'Export',
      label: 'Export JIT Governance & SOC Sign-Off Report (Markdown / JSON)',
      run: () => void handleOpenReport(),
    },
    ...(dashboard?.scenario.available ?? []).map((sc) => ({
      id: `scen-${sc.slug}`,
      group: 'Scenario',
      label: `Load Scenario: ${sc.name}`,
      run: async () => {
        const d = await api.activateScenario(sc.slug);
        setDashboard(d);
        await refreshRules();
        notify(`Scenario: ${sc.name}`);
      },
    })),
    ...(dashboard?.identities ?? []).map((id) => ({
      id: `ident-${id.principal}`,
      group: 'Identity',
      label: `${id.principal} (${id.trust_posture.replaceAll('_', ' ')})`,
      run: () => {
        setSelectedIdentity(id.principal);
        setView('identities');
      },
    })),
    ...(dashboard?.leases ?? []).map((ls) => ({
      id: `lease-${ls.lease_id}`,
      group: 'Pass',
      label: `${ls.lease_id} · ${ls.principal} → ${ls.role_name} (${ls.status})`,
      run: () => {
        setHighlightedLeaseId(ls.lease_id);
        setView('passes');
      },
    })),
    ...rules.map((r) => ({
      id: `rule-${r.id}`,
      group: 'Rule',
      label: `${r.id}: ${r.name}`,
      run: () => setView('posture'),
    })),
  ].filter((x) => !paletteQuery || x.label.toLowerCase().includes(paletteQuery.toLowerCase()));

  return (
    <>
      {error && (
        <div style={{ padding: '12px 24px', color: 'var(--crimson)', borderBlockEnd: '2px solid var(--crimson)' }}>
          <strong>API Error:</strong> {error}
        </div>
      )}

      {dashboard && (
        <div className="chrono-shell">
          {/* Left Sticky Chronometer & Ledger Tower (Zero Top Navbar!) */}
          <aside className="chrono-tower" aria-label="Chronometer & Scenario Tower">
            <div className="tower-masthead">
              <div className="tower-wordmark">
                <span className="tower-dot" />
                <span>HOURGLASS</span>
              </div>
              <span className="mono" style={{ fontSize: '0.68rem', fontWeight: 700, color: 'var(--muted)' }}>
                JIT // ZSP
              </span>
            </div>

            {/* Precision 300-Degree Radial Watch-Bezel Dial */}
            <ChronometerDial
              swimlane={dashboard.swimlane}
              leases={dashboard.leases}
              activities={dashboard.activities}
            />

            {/* Hairline Editorial Stat Ledger */}
            <div className="tower-ledger">
              <div className="tower-stat">
                <div className="tower-stat-num tabular" style={{ color: 'var(--emerald)' }}>
                  {dashboard.kpis.active_leases}
                </div>
                <div className="tower-stat-lbl">Live Passes</div>
              </div>
              <div className="tower-stat">
                <div
                  className="tower-stat-num tabular"
                  style={{
                    color:
                      dashboard.kpis.open_violations > 0 ? 'var(--crimson)' : 'var(--emerald)',
                  }}
                >
                  {dashboard.kpis.open_violations}
                </div>
                <div className="tower-stat-lbl">Open Breaches</div>
              </div>
              <div className="tower-stat">
                <div
                  className="tower-stat-num tabular"
                  style={{
                    color: dashboard.kpis.post_expiry_calls > 0 ? 'var(--crimson)' : undefined,
                  }}
                >
                  {dashboard.kpis.post_expiry_calls}
                </div>
                <div className="tower-stat-lbl">Post-Expiry</div>
              </div>
              <div className="tower-stat">
                <div
                  className="tower-stat-num tabular"
                  style={{
                    color: dashboard.kpis.shadow_admin_calls > 0 ? 'var(--crimson)' : undefined,
                  }}
                >
                  {dashboard.kpis.shadow_admin_calls}
                </div>
                <div className="tower-stat-lbl">Zero-Lease Shadow</div>
              </div>
            </div>

            {/* Scenario Selector & Clock Re-Anchor */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <label htmlFor="hg-scenario-select" className="eyebrow">
                OPERATIONAL TAPE SCENARIO
              </label>
              <select
                id="hg-scenario-select"
                className="select"
                value={dashboard.scenario.active_slug}
                onChange={async (e) => {
                  const d = await api.activateScenario(e.target.value);
                  setDashboard(d);
                  await refreshRules();
                  notify(`Loaded tape: ${d.scenario.name}`);
                }}
              >
                {dashboard.scenario.available.map((sc) => (
                  <option key={sc.slug} value={sc.slug}>
                    {sc.name}
                  </option>
                ))}
              </select>
              <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
                {dashboard.scenario.description}
              </div>
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-primary"
                style={{ flex: 1 }}
                onClick={() => setRequestOpen(true)}
              >
                <Plus size={14} /> Issue JIT Pass
              </button>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const d = await api.resetScenario(dashboard.scenario.active_slug);
                  setDashboard(d);
                  await refreshRules();
                  notify('Re-anchored scenario clock & reset defaults');
                }}
                title="Reset scenario & re-anchor UTC clock"
              >
                <RotateCcw size={13} /> Reset
              </button>
            </div>

            {/* Tamper-Evident SHA-256 Hash-Chained Audit Ledger Card */}
            {dashboard.audit_chain && (
              <div
                style={{
                  padding: '10px 12px',
                  borderRadius: 6,
                  background: 'var(--card-alt)',
                  border: `1.5px solid ${dashboard.audit_chain.valid ? 'var(--border-strong)' : 'var(--crimson)'}`,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 6,
                    flexWrap: 'wrap',
                  }}
                >
                  <span
                    className={`tag ${dashboard.audit_chain.valid ? 'tag-emerald' : 'tag-crimson'}`}
                  >
                    <Link2 size={11} />{' '}
                    {dashboard.audit_chain.valid
                      ? `SHA-256 CHAIN · ${dashboard.audit_chain.entry_count} BLOCKS`
                      : `CHAIN TAMPERED (#${dashboard.audit_chain.broken_at_seq})`}
                  </span>
                </div>
                <div
                  className="mono"
                  style={{
                    fontSize: '0.69rem',
                    color: 'var(--muted)',
                    overflowWrap: 'anywhere',
                  }}
                >
                  HEAD #{dashboard.audit_chain.head_hash.slice(0, 14)}…
                </div>
                <button
                  type="button"
                  className="btn"
                  style={{ width: '100%', padding: '5px 8px', fontSize: '0.73rem' }}
                  onClick={() => void handleVerifyChain()}
                >
                  <ShieldCheck size={13} /> Verify Cryptographic Chain
                </button>
              </div>
            )}
          </aside>

          {/* Right Fluid Stage */}
          <main className="chrono-stage">
            {view === 'passes' && (
              <>
                <div className="stage-section-header">
                  <div>
                    <div className="eyebrow">TEMPORAL PRIVILEGE GOVERNANCE</div>
                    <h1 className="section-title">Live Vault &amp; Boarding-Pass Ledger</h1>
                  </div>
                  <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
                    {dashboard.kpis.covered_calls} IN-CONTRACT CALLS ·{' '}
                    {dashboard.kpis.pending_requests} CO-SIGNER QUEUE
                  </div>
                </div>

                <TemporalSwimlane
                  swimlane={dashboard.swimlane}
                  onSelectLease={(lid) => setHighlightedLeaseId(lid)}
                />

                <div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'baseline',
                      gap: 8,
                      flexWrap: 'wrap',
                      marginBottom: 10,
                    }}
                  >
                    <span className="eyebrow" style={{ color: 'var(--text)' }}>
                      ISSUED &amp; PENDING ACCESS TICKETS ({dashboard.leases.length})
                    </span>
                    <span style={{ fontSize: '0.76rem', color: 'var(--muted)' }}>
                      Dual-control required · tear stub to revoke &amp; mint AWSRevokeOlderSessions
                    </span>
                  </div>

                  <div className="boarding-stack">
                    {dashboard.leases.map((ls) => (
                      <WalletLeaseCard
                        key={ls.lease_id}
                        lease={ls}
                        highlighted={highlightedLeaseId === ls.lease_id}
                        onNotify={notify}
                        onApprove={async (leaseId, approver) => {
                          try {
                            const d = await api.approveLease(leaseId, approver);
                            setDashboard(d);
                            notify(`Co-signed ${leaseId} as ${approver}`);
                          } catch (err) {
                            notify(err instanceof Error ? err.message : 'Approval rejected');
                          }
                        }}
                        onDeny={async (leaseId) => {
                          const d = await api.denyLease(
                            leaseId,
                            'lead.marcus@acme.io',
                            'Denied during peer review',
                          );
                          setDashboard(d);
                          notify(`Denied ${leaseId}`);
                        }}
                        onRevoke={async (leaseId) => {
                          const d = await api.revokeLease(leaseId);
                          setDashboard(d);
                          await refreshRules();
                          notify(
                            `Tore stub ${leaseId} & minted AWSRevokeOlderSessions cutoff policy`,
                          );
                        }}
                        onExtend={async (leaseId, approver) => {
                          try {
                            const d = await api.extendLease(leaseId, approver, 15);
                            setDashboard(d);
                            notify(`Co-signed +15m extension on ${leaseId} (${approver})`);
                          } catch (err) {
                            notify(err instanceof Error ? err.message : 'Extension rejected');
                          }
                        }}
                        onRetroAudit={async (leaseId, reviewer, notes) => {
                          try {
                            const d = await api.retroAuditLease(leaseId, reviewer, notes);
                            setDashboard(d);
                            notify(`Completed dual-control SEV-1 retro-audit on ${leaseId}`);
                          } catch (err) {
                            notify(err instanceof Error ? err.message : 'Retro-audit rejected');
                          }
                        }}
                        onInspectIdentity={(pr) => {
                          setSelectedIdentity(pr);
                          setView('identities');
                        }}
                      />
                    ))}
                  </div>
                </div>
              </>
            )}

            {view === 'violations' && (
              <ViolationsPage
                alerts={dashboard.alerts}
                onUpdated={(d) => {
                  setDashboard(d);
                  void refreshRules();
                }}
                onNotify={notify}
              />
            )}

            {view === 'identities' && (
              <IdentityProfilesPage
                identities={dashboard.identities}
                selectedPrincipal={selectedIdentity}
                onJumpToLease={(lid) => {
                  setHighlightedLeaseId(lid);
                  setView('passes');
                }}
              />
            )}

            {view === 'posture' && (
              <PostureRulesPage
                rolePostures={dashboard.role_postures}
                rules={rules}
                onDashboardUpdate={setDashboard}
                onRefreshRules={refreshRules}
                onNotify={notify}
              />
            )}

            {view === 'replay' && (
              <ReplayPage
                dashboard={dashboard}
                onUpdated={(d) => {
                  setDashboard(d);
                  void refreshRules();
                }}
                onJumpViolations={() => setView('violations')}
                onNotify={notify}
              />
            )}
          </main>
        </div>
      )}

      {/* Floating Bottom Pill Dock (iPadOS / Dynamic Island Architecture — No Top Navbar!) */}
      <nav className="floating-dock" aria-label="Hourglass Workspace Dock">
        <button
          type="button"
          className="dock-btn"
          aria-current={view === 'passes' ? 'page' : undefined}
          onClick={() => setView('passes')}
        >
          <Ticket size={14} /> Live Vault
          {(kpis?.pending_requests ?? 0) > 0 && (
            <span className="pip pip-amber tabular">{kpis?.pending_requests}</span>
          )}
        </button>

        <button
          type="button"
          className="dock-btn"
          aria-current={view === 'violations' ? 'page' : undefined}
          onClick={() => setView('violations')}
        >
          <ShieldAlert size={14} /> Breach Ledger
          {(kpis?.open_violations ?? 0) > 0 && (
            <span className="pip tabular">{kpis?.open_violations}</span>
          )}
        </button>

        <button
          type="button"
          className="dock-btn"
          aria-current={view === 'identities' ? 'page' : undefined}
          onClick={() => {
            setSelectedIdentity(null);
            setView('identities');
          }}
        >
          <Users size={14} /> Identities
        </button>

        <button
          type="button"
          className="dock-btn"
          aria-current={view === 'posture' ? 'page' : undefined}
          onClick={() => setView('posture')}
        >
          <ShieldCheck size={14} /> ZSP &amp; Rules
        </button>

        <button
          type="button"
          className="dock-btn"
          aria-current={view === 'replay' ? 'page' : undefined}
          onClick={() => setView('replay')}
        >
          <UploadCloud size={14} /> Replay
        </button>

        <span className="dock-sep" aria-hidden="true" />

        <button
          type="button"
          className="dock-btn"
          onClick={() => void handleOpenReport()}
          title="Export Sign-Off Report"
        >
          <FileText size={14} /> Export
        </button>

        <button
          type="button"
          className="dock-btn"
          onClick={() => setPaletteOpen(true)}
          aria-label="Open Spotlight Command Palette"
        >
          <Search size={14} /> <span className="mono" style={{ fontSize: '0.7rem' }}>⌘K</span>
        </button>

        <button
          type="button"
          className="dock-btn"
          onClick={toggleScheme}
          aria-label={`Switch theme (current: ${scheme})`}
          title={`Paper stock: ${scheme}`}
        >
          {scheme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
        </button>
      </nav>

      {/* Request New Scoped JIT Lease Modal */}
      <RequestLeaseDialog
        open={requestOpen}
        roles={dashboard?.role_postures ?? []}
        onClose={() => setRequestOpen(false)}
        onSubmit={async (payload) => {
          const d = await api.createLease(payload);
          setDashboard(d);
          setView('passes');
          notify(`Issued JIT ticket (${payload.ticket_id}) — awaiting peer co-signer`);
        }}
      />

      {/* Spotlight ⌘K Command Palette */}
      <dialog
        ref={paletteRef}
        className="hg-dialog"
        aria-label="Spotlight Command Palette"
        onClose={() => setPaletteOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            padding: '14px 18px',
            borderBlockEnd: '1.5px solid var(--border-strong)',
          }}
        >
          <Search size={16} color="var(--muted)" />
          <input
            type="search"
            value={paletteQuery}
            onChange={(e) => setPaletteQuery(e.target.value)}
            placeholder="Jump to boarding pass, scenario, rule, or export…"
            aria-label="Spotlight search"
            style={{
              flex: 1,
              background: 'transparent',
              border: 'none',
              outline: 'none',
              color: 'var(--text)',
              font: 'inherit',
              fontSize: '0.9rem',
            }}
          />
        </div>
        <div style={{ maxHeight: 330, overflowY: 'auto', padding: 8 }}>
          {paletteItems.slice(0, 14).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                void item.run();
                setPaletteOpen(false);
              }}
              style={{
                width: '100%',
                textAlign: 'start',
                background: 'transparent',
                border: 'none',
                borderRadius: 4,
                padding: '9px 12px',
                color: 'inherit',
                font: 'inherit',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <span className="tag">{item.group}</span>
              <span style={{ fontSize: '0.84rem', fontWeight: 600 }}>{item.label}</span>
            </button>
          ))}
        </div>
      </dialog>

      {/* Sign-Off Governance Report Modal */}
      <dialog
        ref={reportRef}
        className="hg-dialog hg-dialog-wide"
        aria-label="Export JIT Governance & SOC Sign-Off Report"
        onClose={() => setReportOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            padding: '14px 18px',
            borderBlockEnd: '1.5px solid var(--border-strong)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <strong style={{ fontSize: '0.95rem' }}>
              JIT Privilege &amp; Temporal SOC Sign-Off Report
            </strong>
            <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
              Export active/expired tickets, temporal breaches, and ZSP role posture
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <div className="seg-group">
              <button
                type="button"
                className="seg-btn"
                aria-pressed={reportFmt === 'markdown'}
                onClick={() => setReportFmt('markdown')}
              >
                Markdown
              </button>
              <button
                type="button"
                className="seg-btn"
                aria-pressed={reportFmt === 'json'}
                onClick={() => setReportFmt('json')}
              >
                JSON
              </button>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => {
                if (!reportData) return;
                const txt =
                  reportFmt === 'markdown'
                    ? reportData.markdown
                    : JSON.stringify(reportData.json_report, null, 2);
                void navigator.clipboard.writeText(txt);
                notify('Copied governance report');
              }}
            >
              <Copy size={13} /> Copy
            </button>
            <button type="button" className="btn btn-primary" onClick={handleDownloadReport}>
              <Download size={13} /> Download .{reportFmt === 'markdown' ? 'md' : 'json'}
            </button>
            <button
              type="button"
              className="btn"
              aria-label="Close report modal"
              onClick={() => setReportOpen(false)}
            >
              <X size={14} />
            </button>
          </div>
        </div>
        <div style={{ padding: 16 }}>
          <pre
            className="code-block mono"
            style={{
              maxHeight: '62dvh',
              whiteSpace: reportFmt === 'markdown' ? 'pre-wrap' : 'pre',
              overflowWrap: 'anywhere',
            }}
          >
            {reportData
              ? reportFmt === 'markdown'
                ? reportData.markdown
                : JSON.stringify(reportData.json_report, null, 2)
              : 'Generating report…'}
          </pre>
        </div>
      </dialog>

      {/* Tamper-Evident SHA-256 Audit Chain Verification Modal */}
      <dialog
        ref={chainRef}
        className="hg-dialog hg-dialog-wide"
        aria-label="SHA-256 Tamper-Evident Lease Audit Chain"
        onClose={() => setChainOpen(false)}
        {...({ closedby: 'any' } as Record<string, string>)}
      >
        <div
          style={{
            padding: '14px 18px',
            borderBlockEnd: '1.5px solid var(--border-strong)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <strong style={{ fontSize: '0.95rem' }}>
                Tamper-Evident SHA-256 Lease Audit Chain
              </strong>
              {chainData && (
                <span className={`tag ${chainData.valid ? 'tag-emerald' : 'tag-crimson'}`}>
                  {chainData.valid
                    ? `INTACT · ${chainData.entry_count} BLOCKS VERIFIED`
                    : `BROKEN AT BLOCK #${chainData.broken_at_seq}`}
                </span>
              )}
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--muted)', marginTop: 2 }}>
              SHA256(seq | prev_hash | lease_id | action | actor | recorded_at | scope_digest |
              note)
            </div>
          </div>

          <button
            type="button"
            className="btn"
            aria-label="Close audit chain modal"
            onClick={() => setChainOpen(false)}
          >
            <X size={14} />
          </button>
        </div>

        <div
          style={{
            padding: 16,
            maxHeight: '64dvh',
            overflowY: 'auto',
            display: 'flex',
            flexDirection: 'column',
            gap: 8,
          }}
        >
          {chainData?.failure_reason && (
            <div
              style={{
                padding: '10px 12px',
                borderRadius: 4,
                background: 'color-mix(in srgb, var(--crimson) 10%, var(--card-alt))',
                border: '1px solid var(--crimson)',
                color: 'var(--crimson)',
                fontSize: '0.8rem',
                fontWeight: 700,
              }}
            >
              Tamper Detected: {chainData.failure_reason}
            </div>
          )}

          {(chainData?.recent_blocks ?? []).map((blk) => (
            <div
              key={blk.seq}
              style={{
                padding: '10px 12px',
                borderRadius: 4,
                background: 'var(--card-alt)',
                border: '1px solid var(--border-strong)',
                display: 'flex',
                flexDirection: 'column',
                gap: 5,
                fontSize: '0.76rem',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                  <span className="tag mono">BLOCK #{blk.seq}</span>
                  <span className="tag tag-indigo mono">{blk.lease_id}</span>
                  <span className="tag tag-emerald mono">{blk.action.toUpperCase()}</span>
                  <strong className="mono">{blk.actor}</strong>
                </div>
                <span className="mono tabular" style={{ color: 'var(--muted)', fontSize: '0.72rem' }}>
                  {formatUtcClock(blk.recorded_at)} UTC
                </span>
              </div>

              {blk.note && <div style={{ color: 'var(--muted)' }}>{blk.note}</div>}

              <div
                className="mono"
                style={{
                  fontSize: '0.69rem',
                  color: 'var(--muted)',
                  display: 'grid',
                  gap: 2,
                  overflowWrap: 'anywhere',
                }}
              >
                <div>
                  <strong>PREV:</strong> {blk.prev_hash}
                </div>
                <div>
                  <strong>HASH:</strong>{' '}
                  <span style={{ color: 'var(--emerald)', fontWeight: 700 }}>{blk.entry_hash}</span>
                </div>
                <div>
                  <strong>SCOPE DIGEST:</strong> {blk.scope_digest}
                </div>
              </div>
            </div>
          ))}
        </div>
      </dialog>

      {toast && (
        <div role="status" aria-live="polite" className="hg-toast">
          {toast}
        </div>
      )}
    </>
  );
}

export default App;
