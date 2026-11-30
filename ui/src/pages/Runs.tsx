/*
ui/src/pages/Runs.tsx
Remediation activity, status filters, and links to run reports.
*/

import { useState } from 'react';
import { fetchRunReport, type RunSummary } from '../api/client';
import { PageHeader, RefreshButton, StatCard } from '../components/Dashboard';
import { ReportModal } from '../components/ReportModal';
import {
  IconShield, IconShieldCheck, IconAlertTriangle, IconGitPullRequest,
  IconFileText, IconExternalLink, IconCopy, IconCheck, IconInbox,
} from '../components/Icons';

interface RunsProps {
  data: RunSummary[] | null;
  refreshing: boolean;
  failed: boolean;
  onRefresh: () => Promise<void>;
}

const FILTERS = [
  { label: 'All runs', code: undefined },
  { label: 'Completed', code: 0 },
  { label: 'Awaiting review', code: 10 },
  { label: 'Blocked', code: 20 },
] as const;

const MODE_LABELS: Record<string, string> = { pr: 'Pull request', report: 'Report only', 'dry-run': 'Dry run' };

function RunStatus({ run }: { run: RunSummary }) {
  let label: string;
  let tone: 'blue' | 'green' | 'amber' | 'red' | undefined;
  if (run.terminal_status === 'queued' || run.terminal_status === 'running' || run.exit_code === null) {
    label = run.terminal_status === 'running' ? 'Running' : 'Queued';
    tone = 'blue';
  } else if (run.exit_code === 0) {
    label = run.terminal_status === 'verified' ? 'Verified' : 'Completed';
    tone = 'green';
  } else if (run.exit_code === 10) {
    label = 'Awaiting review';
    tone = 'amber';
  } else {
    label = run.exit_code === 20 ? 'Policy blocked' : run.exit_code === 30 ? 'Verification failed' : 'Failed';
    tone = 'red';
  }

  return <span className="status-pill" data-tone={tone}><span className="status-dot" />{label}</span>;
}

export function Runs({ data, refreshing, failed, onRefresh }: RunsProps) {
  const [filter, setFilter] = useState<number | undefined>();
  const [query, setQuery] = useState('');
  const [selectedRunReport, setSelectedRunReport] = useState<{
    runId: string;
    markdown: string | null;
    error: boolean;
  } | null>(null);
  const [reportLoadingId, setReportLoadingId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [copyError, setCopyError] = useState(false);

  const runs = data ?? [];
  const normalizedQuery = query.trim().toLowerCase();
  const filteredRuns = runs.filter((run) => (
    (filter === undefined || run.exit_code === filter)
      && (!normalizedQuery || [run.repo_path, run.run_id].some((field) => field?.toLowerCase().includes(normalizedQuery)))
  ));

  const copyId = async (runId: string) => {
    try {
      await navigator.clipboard.writeText(runId);
      setCopyError(false);
      setCopiedId(runId);
      setTimeout(() => setCopiedId((current) => current === runId ? null : current), 1500);
    } catch {
      setCopyError(true);
    }
  };

  const openReport = async (runId: string) => {
    setSelectedRunReport({ runId, markdown: null, error: false });
    setReportLoadingId(runId);
    try {
      const markdown = await fetchRunReport(runId);
      setSelectedRunReport((current) => (
        current?.runId === runId ? { runId, markdown, error: false } : current
      ));
    } catch {
      setSelectedRunReport((current) => (
        current?.runId === runId ? { runId, markdown: null, error: true } : current
      ));
    } finally {
      setReportLoadingId((current) => current === runId ? null : current);
    }
  };

  return (
    <div className="dashboard-page">
      <PageHeader
        hero
        title="Remediation runs"
        description="Track security findings, review gates, and pull requests across recent runs."
        action={<RefreshButton onHero refreshing={refreshing} onRefresh={() => void onRefresh()} label="Sync runs" />}
      />

      {failed && (
        <p role="alert" className="dashboard-notice" data-tone="red">
          {data ? 'Could not refresh runs. The last loaded results may be stale.' : 'Could not load runs. Try refreshing the list.'}
        </p>
      )}

      <div className="stat-grid" aria-label="Recent run totals">
        <StatCard label="Recent runs" value={data ? runs.length : '—'} icon={IconShield} />
        <StatCard label="Completed" value={data ? runs.filter((run) => run.exit_code === 0).length : '—'} icon={IconShieldCheck} tone="green" />
        <StatCard label="Awaiting review" value={data ? runs.filter((run) => run.exit_code === 10).length : '—'} icon={IconAlertTriangle} tone="amber" />
        <StatCard label="Pull requests" value={data ? runs.reduce((total, run) => total + (run.prs_count ?? run.prs?.length ?? 0), 0) : '—'} icon={IconGitPullRequest} tone="blue" />
      </div>

      <section className="dashboard-panel overflow-hidden" aria-labelledby="run-activity-title">
        <div className="table-heading">
          <div>
            <h2 className="panel-title" id="run-activity-title">Run activity</h2>
            {data && <p className="panel-caption">Showing {filteredRuns.length} of {runs.length} recent runs</p>}
          </div>
          {data && (
            <label className="w-full sm:w-60">
              <span className="sr-only">Search by repository or run ID</span>
              <input value={query} onChange={(event) => setQuery(event.target.value)} type="search" placeholder="Search repository or run ID" className="field-control" />
            </label>
          )}
        </div>

        {data && (
          <div className="table-controls">
            <div className="table-filters" aria-label="Run status filters">
              {FILTERS.map(({ label, code }) => (
                <button type="button" className="table-filter" key={label} aria-pressed={filter === code} onClick={() => setFilter(code)}>{label}</button>
              ))}
            </div>
            {copyError && <p role="alert" className="text-sm text-rose-700">Could not copy the run ID.</p>}
          </div>
        )}

        {!data ? (
          <p className="empty-state panel-caption" role={failed ? undefined : 'status'}>{failed ? 'Run activity is unavailable.' : 'Loading run activity…'}</p>
        ) : filteredRuns.length === 0 ? (
          <div className="empty-state border-t border-[var(--line)]">
            <span className="stat-icon"><IconInbox className="size-6" /></span>
            <h3 className="panel-title">{runs.length ? 'No matching runs' : 'No runs recorded'}</h3>
            {runs.length > 0 && <p className="panel-caption">Try a different search or status filter.</p>}
          </div>
        ) : (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Run activity table">
            <table className="dashboard-table runs-table" role="table">
              <thead>
                <tr>
                  <th scope="col">Repository / Run ID</th>
                  <th scope="col">Status</th>
                  <th scope="col">Findings / Plans</th>
                  <th scope="col">Pull requests</th>
                  <th scope="col">Mode / notes</th>
                  <th scope="col"><span className="sr-only">Report</span></th>
                </tr>
              </thead>
              <tbody>
                {filteredRuns.map((run) => (
                  <tr key={run.run_id}>
                    <td data-column="repository">
                      <span className="run-repo" title={run.repo_path}>{run.repo_path?.replace(/^\.\.\//, '') || 'Workspace'}</span>
                      <div className="flex items-center gap-1">
                        <code className="run-id">{run.run_id}</code>
                        <button type="button" className="inline-grid size-6 place-items-center rounded-md text-slate-500 hover:bg-violet-50 hover:text-violet-800" aria-label={copiedId === run.run_id ? 'Run ID copied' : 'Copy run ID ' + run.run_id} onClick={() => void copyId(run.run_id)}>
                          {copiedId === run.run_id ? <IconCheck className="size-3" /> : <IconCopy className="size-3" />}
                        </button>
                      </div>
                    </td>
                    <td data-column="status"><RunStatus run={run} /></td>
                    <td data-column="counts"><span className="run-counts"><strong>{run.findings_count}</strong> findings <span aria-hidden="true">·</span> <strong>{run.plans_count}</strong> plans</span></td>
                    <td data-column="pulls">
                      {run.prs?.length ? (
                        <div className="flex flex-col items-start gap-1">
                          {run.prs.map((pr, index) => {
                            const number = pr.pr_url?.match(/\/pull\/(\d+)/)?.[1];
                            const title = pr.title || pr.branch || 'Pull request';
                            return pr.pr_url && /^https?:\/\//i.test(pr.pr_url)
                              ? <a className="run-link inline-flex items-center gap-1" key={index} href={pr.pr_url} target="_blank" rel="noreferrer" title={title}>{number ? '#' + number : title}<IconExternalLink className="size-3 shrink-0" /></a>
                              : <span key={index} className="run-note">{title}</span>;
                          })}
                        </div>
                      ) : <span className="run-counts">{run.prs_count || '—'}</span>}
                    </td>
                    <td data-column="notes">
                      <p className="run-note" title={run.blocking_reason || undefined}>
                        {run.blocking_reason || (run.mode ? MODE_LABELS[run.mode] ?? run.mode : '—')}
                      </p>
                    </td>
                    <td data-column="report" className="text-right">
                      <button
                        type="button"
                        className="dashboard-button whitespace-nowrap"
                        disabled={reportLoadingId !== null}
                        onClick={() => void openReport(run.run_id)}
                      >
                        {reportLoadingId === run.run_id ? (
                          <><span className="size-4 animate-spin rounded-full border-2 border-violet-200 border-t-violet-700" aria-hidden="true" /> Loading…</>
                        ) : (
                          <><IconFileText className="size-4" /> Report</>
                        )}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedRunReport && (
        <ReportModal
          runId={selectedRunReport.runId}
          markdown={selectedRunReport.markdown ?? ''}
          loading={selectedRunReport.markdown === null && !selectedRunReport.error}
          error={selectedRunReport.error}
          onRetry={() => void openReport(selectedRunReport.runId)}
          onClose={() => setSelectedRunReport(null)}
        />
      )}
    </div>
  );
}

export default Runs;
