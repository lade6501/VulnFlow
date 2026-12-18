/*
ui/src/pages/RunDetail.tsx
On-demand run inspection page using TanStack Query to lazily load overview, findings,
plans, execution logs, verification, audit history, and complete reports per tab.
*/

import { lazy, Suspense, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import {
  fetchRunAudit,
  fetchRunFindings,
  fetchRunLogs,
  fetchRunOverview,
  fetchRunPlans,
  fetchRunReport,
  fetchRunVerification,
  isTerminalRunStatus,
} from '../api/client';
import { queryKeys } from '../api/queryClient';
import { PageHeader, PaginationBar, RefreshButton, StatCard } from '../components/Dashboard';
import { ErrorBoundary } from '../components/ErrorBoundary';
import {
  IconAlertTriangle,
  IconCheckCircle,
  IconExternalLink,
  IconFileText,
  IconGitPullRequest,
  IconShield,
  IconShieldCheck,
} from '../components/Icons';

const ReportMarkdown = lazy(() => import('../components/ReportMarkdown'));

type DetailTab = 'overview' | 'findings' | 'plans' | 'logs' | 'verification' | 'audit' | 'report';

const DETAIL_TABS: { id: DetailTab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'findings', label: 'Findings' },
  { id: 'plans', label: 'Remediation Plans' },
  { id: 'logs', label: 'Execution Logs' },
  { id: 'verification', label: 'Verification' },
  { id: 'audit', label: 'Audit History' },
  { id: 'report', label: 'Complete Report' },
];

interface RunDetailProps {
  runId: string;
  onBack: () => void;
}

function Pager({
  page,
  total,
  limit,
  onPageChange,
}: {
  page: number;
  total: number;
  limit: number;
  onPageChange: (nextPage: number) => void;
}) {
  return (
    <PaginationBar
      page={page}
      totalItems={total}
      pageSize={limit}
      onPageChange={onPageChange}
    />
  );
}

export function RunDetail({ runId, onBack }: RunDetailProps) {
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [findingsPage, setFindingsPage] = useState(1);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [plansPage, setPlansPage] = useState(1);
  const [logsPage, setLogsPage] = useState(1);
  const [verPage, setVerPage] = useState(1);
  const [auditPage, setAuditPage] = useState(1);

  const overviewQuery = useQuery({
    queryKey: queryKeys.runs.overview(runId),
    queryFn: ({ signal }) => fetchRunOverview(runId, signal),
    staleTime: (query) =>
      isTerminalRunStatus(query.state.data?.terminal_status) ? Infinity : 10_000,
  });

  const overview = overviewQuery.data ?? null;
  const terminal = isTerminalRunStatus(overview?.terminal_status);
  const sectionStaleTime = terminal ? Infinity : 10_000;

  const findingsQuery = useQuery({
    queryKey: queryKeys.runs.findings(runId, { page: findingsPage, limit: 10, severity: severityFilter }),
    queryFn: ({ signal }) =>
      fetchRunFindings(runId, { page: findingsPage, limit: 10, severity: severityFilter }, signal),
    enabled: activeTab === 'findings',
    placeholderData: keepPreviousData,
    staleTime: sectionStaleTime,
  });

  const plansQuery = useQuery({
    queryKey: queryKeys.runs.plans(runId, { page: plansPage, limit: 10 }),
    queryFn: ({ signal }) => fetchRunPlans(runId, { page: plansPage, limit: 10 }, signal),
    enabled: activeTab === 'plans',
    placeholderData: keepPreviousData,
    staleTime: sectionStaleTime,
  });

  const logsQuery = useQuery({
    queryKey: queryKeys.runs.logs(runId, { page: logsPage, limit: 10 }),
    queryFn: ({ signal }) => fetchRunLogs(runId, { page: logsPage, limit: 10 }, signal),
    enabled: activeTab === 'logs',
    placeholderData: keepPreviousData,
    staleTime: sectionStaleTime,
  });

  const verQuery = useQuery({
    queryKey: queryKeys.runs.verification(runId, { page: verPage, limit: 10 }),
    queryFn: ({ signal }) => fetchRunVerification(runId, { page: verPage, limit: 10 }, signal),
    enabled: activeTab === 'verification',
    placeholderData: keepPreviousData,
    staleTime: sectionStaleTime,
  });

  const auditQuery = useQuery({
    queryKey: queryKeys.runs.audit(runId, { page: auditPage, limit: 10 }),
    queryFn: ({ signal }) => fetchRunAudit(runId, { page: auditPage, limit: 10 }, signal),
    enabled: activeTab === 'audit',
    placeholderData: keepPreviousData,
    staleTime: sectionStaleTime,
  });

  const reportQuery = useQuery({
    queryKey: queryKeys.runs.report(runId),
    queryFn: ({ signal }) => fetchRunReport(runId, signal),
    enabled: activeTab === 'report',
    staleTime: sectionStaleTime,
  });

  const activeSectionError =
    (activeTab === 'findings' && findingsQuery.error)
    || (activeTab === 'plans' && plansQuery.error)
    || (activeTab === 'logs' && logsQuery.error)
    || (activeTab === 'verification' && verQuery.error)
    || (activeTab === 'audit' && auditQuery.error)
    || (activeTab === 'report' && reportQuery.error)
    || null;

  const isRefreshing =
    overviewQuery.isFetching
    || findingsQuery.isFetching
    || plansQuery.isFetching
    || logsQuery.isFetching
    || verQuery.isFetching
    || auditQuery.isFetching
    || reportQuery.isFetching;

  const handleRefreshAll = async () => {
    await overviewQuery.refetch();
    if (activeTab === 'findings') await findingsQuery.refetch();
    else if (activeTab === 'plans') await plansQuery.refetch();
    else if (activeTab === 'logs') await logsQuery.refetch();
    else if (activeTab === 'verification') await verQuery.refetch();
    else if (activeTab === 'audit') await auditQuery.refetch();
    else if (activeTab === 'report') await reportQuery.refetch();
  };

  return (
    <div className="dashboard-page">
      <div className="flex items-center gap-2">
        <button type="button" onClick={onBack} className="dashboard-button text-xs min-h-[34px] py-1 px-3">
          &larr; Back to runs
        </button>
      </div>

      <PageHeader
        title={overview?.repo_path || runId}
        description={`Run ${runId} · Status: ${overview?.terminal_status || 'loading'} · Mode: ${overview?.mode || '—'}${overview?.branch ? ` · Branch: ${overview.branch}` : ''}`}
        action={
          <div className="flex flex-wrap items-center gap-2">
            {overview?.trace_url && (
              <a
                href={overview.trace_url}
                target="_blank"
                rel="noreferrer"
                className="dashboard-button text-xs min-h-[34px] py-1 px-3 inline-flex items-center gap-1.5 text-sky-700 hover:text-sky-900"
              >
                LangSmith Trace <IconExternalLink className="size-3.5" />
              </a>
            )}
            <RefreshButton
              refreshing={isRefreshing}
              onRefresh={() => void handleRefreshAll()}
              label="Refresh"
            />
          </div>
        }
      />

      {overviewQuery.isError && (
        <p role="alert" className="dashboard-notice" data-tone="red">
          {overviewQuery.error instanceof Error ? overviewQuery.error.message : 'Could not load run overview.'}
        </p>
      )}

      {overview && (
        <div className="stat-grid">
          <StatCard label="Findings" value={overview.findings_count} detail={`${overview.deduped_findings_count ?? overview.findings_count} deduped`} icon={IconShield} />
          <StatCard label="Root causes / Plans" value={overview.plans_count} detail={`${overview.root_cause_count ?? 0} root causes`} icon={IconAlertTriangle} tone="amber" />
          <StatCard label="Fixes applied" value={overview.fixes_applied ?? 0} detail={`${overview.approved_count ?? 0} approved · ${overview.pending_count ?? 0} pending`} icon={IconShieldCheck} tone="green" />
          <StatCard label="Pull requests" value={overview.prs_count} detail={overview.reconcile_outcome ? `Reconcile: ${overview.reconcile_outcome}` : undefined} icon={IconGitPullRequest} tone="blue" />
        </div>
      )}

      <div className="table-filters" role="tablist" aria-label="Run inspection sections">
        {DETAIL_TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            aria-pressed={activeTab === tab.id}
            className="table-filter"
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {activeSectionError && (
        <p role="alert" className="dashboard-notice" data-tone="red">
          {activeSectionError instanceof Error ? activeSectionError.message : 'Could not load section.'}
        </p>
      )}

      {activeTab === 'overview' && (
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Run overview</h2>
          {overviewQuery.isPending ? (
            <p className="panel-caption" role="status">Loading run overview…</p>
          ) : overview ? (
            <div className="grid gap-4 md:grid-cols-2 text-xs">
              <div className="evidence-block space-y-2">
                <p><strong>Run ID:</strong> <code className="font-mono">{overview.run_id}</code></p>
                <p><strong>Repository:</strong> {overview.repo_path || 'Workspace'}</p>
                <p><strong>Ecosystem / Scanner:</strong> {overview.ecosystem || 'unknown'} / {overview.scanner || 'trivy'}</p>
                <p><strong>Execution mode:</strong> {overview.mode || 'pr'}</p>
                <p><strong>Current node:</strong> {overview.current_node || 'completed'}</p>
                <p>
                  <strong>LangSmith trace:</strong>{' '}
                  {overview.trace_url ? (
                    <a
                      href={overview.trace_url}
                      target="_blank"
                      rel="noreferrer"
                      className="run-link inline-flex items-center gap-1 font-semibold"
                    >
                      Open trace in LangSmith <IconExternalLink className="size-3" />
                    </a>
                  ) : (
                    <span className="text-slate-400">Trace backend not configured</span>
                  )}
                </p>
                {overview.blocking_reason && (
                  <p><strong>Blocking reason:</strong> {overview.blocking_reason}</p>
                )}
                {overview.error && (
                  <p className="text-rose-700"><strong>Error:</strong> {overview.error}</p>
                )}
              </div>
              <div className="evidence-block space-y-2">
                <p className="font-semibold">Severity breakdown</p>
                {overview.severity_summary && Object.keys(overview.severity_summary).length > 0 ? (
                  <div className="flex flex-wrap gap-2">
                    {Object.entries(overview.severity_summary).map(([sev, count]) => (
                      <span key={sev} className="status-pill">
                        {sev.toUpperCase()}: {count}
                      </span>
                    ))}
                  </div>
                ) : (
                  <p className="panel-caption">No severity counts recorded.</p>
                )}
                <p className="font-semibold pt-2">Pull requests</p>
                {overview.prs?.length ? (
                  <div className="flex flex-col gap-1">
                    {overview.prs.map((pr, idx) => (
                      <div key={idx}>
                        {pr.pr_url && /^https?:\/\//i.test(pr.pr_url) ? (
                          <a href={pr.pr_url} target="_blank" rel="noreferrer" className="run-link inline-flex items-center gap-1">
                            {pr.title || pr.branch || pr.pr_url} <IconExternalLink className="size-3" />
                          </a>
                        ) : (
                          <span>{pr.title || pr.branch || 'Pull request'}</span>
                        )}
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="panel-caption">No pull requests created.</p>
                )}
              </div>
            </div>
          ) : null}
        </section>
      )}

      {activeTab === 'findings' && (
        <section className="dashboard-panel overflow-hidden">
          <div className="table-heading">
            <div>
              <h2 className="panel-title">Vulnerability findings</h2>
              <p className="panel-caption">Loaded on demand with server-side pagination.</p>
            </div>
            <div className="table-filters" aria-label="Filter findings by severity">
              {['all', 'critical', 'high', 'medium', 'low'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  className="table-filter"
                  aria-pressed={severityFilter === sev}
                  onClick={() => {
                    setSeverityFilter(sev);
                    setFindingsPage(1);
                  }}
                >
                  {sev === 'all' ? 'All' : sev.toUpperCase()}
                </button>
              ))}
            </div>
          </div>
          {findingsQuery.isPending ? (
            <p className="empty-state panel-caption" role="status">Loading findings…</p>
          ) : !findingsQuery.data?.items.length ? (
            <p className="empty-state panel-caption">No findings recorded for this filter.</p>
          ) : (
            <>
              <div className="table-scroll">
                <table className="dashboard-table">
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Version</th>
                      <th>Severity</th>
                      <th>CVEs</th>
                      <th>Fix Versions</th>
                      <th>Location</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findingsQuery.data.items.map((f, idx) => (
                      <tr key={f.id || idx}>
                        <td className="font-mono text-xs font-semibold">{f.package || '—'}</td>
                        <td className="font-mono text-xs">{f.version || '—'}</td>
                        <td><span className="status-pill">{(f.severity || 'unknown').toUpperCase()}</span></td>
                        <td className="font-mono text-xs">{(f.cve || []).join(', ') || '—'}</td>
                        <td className="font-mono text-xs">{(f.fix_versions || []).join(', ') || '—'}</td>
                        <td className="font-mono text-xs">{f.location?.file_path || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager
                page={findingsPage}
                total={findingsQuery.data.total}
                limit={findingsQuery.data.limit}
                onPageChange={setFindingsPage}
              />
            </>
          )}
        </section>
      )}

      {activeTab === 'plans' && (
        <section className="dashboard-panel overflow-hidden">
          <div className="table-heading">
            <h2 className="panel-title">Remediation plans</h2>
          </div>
          {plansQuery.isPending ? (
            <p className="empty-state panel-caption" role="status">Loading remediation plans…</p>
          ) : !plansQuery.data?.items.length ? (
            <p className="empty-state panel-caption">No remediation plans recorded.</p>
          ) : (
            <>
              <div className="table-scroll">
                <table className="dashboard-table">
                  <thead>
                    <tr>
                      <th>Plan ID</th>
                      <th>Target Package</th>
                      <th>Action / Version</th>
                      <th>Risk Tier</th>
                      <th>Lifecycle</th>
                      <th>Rationale</th>
                    </tr>
                  </thead>
                  <tbody>
                    {plansQuery.data.items.map((plan) => (
                      <tr key={plan.id}>
                        <td className="font-mono text-xs">{plan.id}</td>
                        <td className="font-mono text-xs font-semibold">{plan.target_package || plan.root_cause_id}</td>
                        <td className="text-xs">{plan.action} &rarr; {plan.target_version || 'N/A'}</td>
                        <td><span className="status-pill">{plan.risk_tier}</span></td>
                        <td className="text-xs">{plan.lifecycle_status || plan.policy_result?.status || 'proposed'}</td>
                        <td className="text-xs text-slate-600 max-w-md">{plan.rationale || plan.policy_result?.reason || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager
                page={plansPage}
                total={plansQuery.data.total}
                limit={plansQuery.data.limit}
                onPageChange={setPlansPage}
              />
            </>
          )}
        </section>
      )}

      {activeTab === 'logs' && (
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Execution logs &amp; patches</h2>
          {logsQuery.isPending ? (
            <p className="panel-caption" role="status">Loading execution logs…</p>
          ) : !logsQuery.data ? null : (
            <>
              {logsQuery.data.created_branches.length > 0 && (
                <div className="text-xs">
                  <strong>Branches:</strong>{' '}
                  {logsQuery.data.created_branches.map((b) => (
                    <code key={b} className="mr-2 font-mono bg-slate-100 px-1.5 py-0.5 rounded">{b}</code>
                  ))}
                </div>
              )}
              {logsQuery.data.patches.length === 0 && logsQuery.data.test_results.length === 0 ? (
                <p className="panel-caption">No patches or execution test logs recorded.</p>
              ) : (
                <div className="space-y-3">
                  {logsQuery.data.patches.map((patch, idx) => (
                    <div key={idx} className="evidence-block space-y-2">
                      <p className="text-xs font-semibold">
                        Patch {patch.plan_id || idx + 1} {patch.file_path ? `· ${patch.file_path}` : ''} {patch.branch ? `(${patch.branch})` : ''}
                      </p>
                      {patch.diff && (
                        <pre className="bg-slate-950 text-emerald-400 font-mono text-[11px] p-3 rounded-lg overflow-x-auto">
                          {patch.diff}
                        </pre>
                      )}
                    </div>
                  ))}
                  {logsQuery.data.test_results.length > 0 && (
                    <div className="evidence-block space-y-2">
                      <h3 className="text-sm font-semibold">Test results</h3>
                      <pre className="bg-slate-900 text-slate-100 font-mono text-[11px] p-3 rounded-lg overflow-x-auto">
                        {JSON.stringify(logsQuery.data.test_results, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
              <Pager
                page={logsPage}
                total={logsQuery.data.total}
                limit={logsQuery.data.limit}
                onPageChange={setLogsPage}
              />
            </>
          )}
        </section>
      )}

      {activeTab === 'verification' && (
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Verification results</h2>
          {verQuery.isPending ? (
            <p className="panel-caption" role="status">Loading verification results…</p>
          ) : !verQuery.data?.items.length ? (
            <p className="panel-caption">No verification results recorded for this run.</p>
          ) : (
            <>
              <div className="space-y-3">
                {verQuery.data.items.map((v, idx) => (
                  <div key={idx} className="evidence-block flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="space-y-1">
                      <p className="font-semibold flex items-center gap-1.5">
                        <IconCheckCircle className="size-4 text-emerald-600" />
                        {v.branch || 'Default branch'} — {v.verified ? 'Verified' : 'Failed verification'}
                      </p>
                      {v.details && <p className="panel-caption">{v.details}</p>}
                    </div>
                    <span className="status-pill" data-tone={v.verified ? 'green' : 'red'}>
                      {v.rescan_clean ? 'Clean rescan' : 'Findings remaining'}
                    </span>
                  </div>
                ))}
              </div>
              <Pager
                page={verPage}
                total={verQuery.data.total}
                limit={verQuery.data.limit}
                onPageChange={setVerPage}
              />
            </>
          )}
        </section>
      )}

      {activeTab === 'audit' && (
        <section className="dashboard-panel overflow-hidden">
          <div className="table-heading">
            <h2 className="panel-title">Audit history</h2>
          </div>
          {auditQuery.isPending ? (
            <p className="empty-state panel-caption" role="status">Loading audit history…</p>
          ) : !auditQuery.data?.items.length ? (
            <p className="empty-state panel-caption">No audit events recorded.</p>
          ) : (
            <>
              <div className="table-scroll">
                <table className="dashboard-table">
                  <thead>
                    <tr>
                      <th>Event</th>
                      <th>Node</th>
                      <th>Actor</th>
                      <th>Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditQuery.data.items.map((ev, idx) => (
                      <tr key={idx}>
                        <td className="font-mono text-xs font-semibold">{ev.event_type || 'EVENT'}</td>
                        <td className="font-mono text-xs">{ev.node || '—'}</td>
                        <td className="text-xs">{ev.actor || 'system'}</td>
                        <td className="font-mono text-[11px] text-slate-600 max-w-lg truncate">
                          {ev.payload ? JSON.stringify(ev.payload) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pager
                page={auditPage}
                total={auditQuery.data.total}
                limit={auditQuery.data.limit}
                onPageChange={setAuditPage}
              />
            </>
          )}
        </section>
      )}

      {activeTab === 'report' && (
        <section className="dashboard-panel panel-body space-y-4">
          <div className="flex items-center gap-2">
            <IconFileText className="size-4" />
            <h2 className="panel-title">Complete report</h2>
          </div>
          {reportQuery.isPending ? (
            <p className="panel-caption" role="status">Loading complete markdown report…</p>
          ) : reportQuery.data ? (
            <ErrorBoundary
              fallback={() => (
                <div className="space-y-3">
                  <div className="dashboard-notice flex flex-wrap items-center justify-between gap-2">
                    <span>Could not load the formatted markdown renderer (a newer UI build may have been deployed). Showing raw markdown below.</span>
                    <button
                      type="button"
                      className="dashboard-button text-xs min-h-[30px] py-1 px-2.5"
                      onClick={() => window.location.reload()}
                    >
                      Reload page
                    </button>
                  </div>
                  <pre className="bg-slate-900 text-slate-100 p-4 rounded-xl font-mono text-xs overflow-x-auto leading-relaxed">
                    {reportQuery.data}
                  </pre>
                </div>
              )}
            >
              <div className="report-markdown max-w-4xl">
                <Suspense fallback={<p className="panel-caption">Rendering report…</p>}>
                  <ReportMarkdown markdown={reportQuery.data} />
                </Suspense>
              </div>
            </ErrorBoundary>
          ) : (
            <p className="panel-caption">No report available for this run.</p>
          )}
        </section>
      )}
    </div>
  );
}

export default RunDetail;
