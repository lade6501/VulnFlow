/*
ui/src/pages/Runs.tsx
Remediation activity with server-side pagination, status/repository filters, and TanStack Query report caching.
*/

import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  fetchRunReport,
  isTerminalRunStatus,
  type PaginationMeta,
  type RunSummary,
} from '../api/client';
import { queryKeys } from '../api/queryClient';
import { PageHeader, PaginationBar, RefreshButton, StatCard } from '../components/Dashboard';
import { ReportModal } from '../components/ReportModal';
import {
  IconShield, IconShieldCheck, IconAlertTriangle, IconGitPullRequest,
  IconFileText, IconExternalLink, IconCopy, IconCheck, IconInbox,
} from '../components/Icons';

interface RunsProps {
  data: RunSummary[] | null;
  pagination?: PaginationMeta | null;
  statusFilter: string;
  searchQuery: string;
  refreshing: boolean;
  failed: boolean;
  onStatusFilterChange: (status: string) => void;
  onSearchQueryChange: (query: string) => void;
  onPageChange: (page: number) => void;
  onInspectRun: (runId: string) => void;
  onRefresh: () => Promise<void>;
}

const FILTERS = [
  { label: 'All runs', value: 'all' },
  { label: 'Completed', value: 'completed' },
  { label: 'Awaiting review', value: 'pending_approval' },
  { label: 'Blocked', value: 'blocked' },
  { label: 'Failed', value: 'failed' },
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

export function Runs({
  data,
  pagination,
  statusFilter,
  searchQuery,
  refreshing,
  failed,
  onStatusFilterChange,
  onSearchQueryChange,
  onPageChange,
  onInspectRun,
  onRefresh,
}: RunsProps) {
  const [draftQuery, setDraftQuery] = useState(searchQuery);
  const debounceTimerRef = useRef<number | undefined>(undefined);
  const [selectedReportTarget, setSelectedReportTarget] = useState<{
    runId: string;
    terminal: boolean;
  } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [copyError, setCopyError] = useState(false);

  const reportQuery = useQuery({
    queryKey: queryKeys.runs.report(selectedReportTarget?.runId ?? ''),
    queryFn: ({ signal }) => fetchRunReport(selectedReportTarget!.runId, signal),
    enabled: Boolean(selectedReportTarget),
    staleTime: selectedReportTarget?.terminal ? Infinity : 10_000,
  });

  useEffect(() => () => window.clearTimeout(debounceTimerRef.current), []);

  const runs = data ?? [];
  const totalCount = pagination?.total ?? runs.length;
  const currentPage = pagination?.page ?? 1;
  const totalPages = pagination?.total_pages ?? 1;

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
        <StatCard label="Total matching runs" value={data ? totalCount : '—'} detail={pagination && totalCount > runs.length ? `Showing ${runs.length} on page ${currentPage}` : undefined} icon={IconShield} />
        <StatCard label="Completed (page)" value={data ? runs.filter((run) => run.exit_code === 0).length : '—'} icon={IconShieldCheck} tone="green" />
        <StatCard label="Awaiting review (page)" value={data ? runs.filter((run) => run.exit_code === 10).length : '—'} icon={IconAlertTriangle} tone="amber" />
        <StatCard label="Pull requests (page)" value={data ? runs.reduce((total, run) => total + (run.prs_count ?? run.prs?.length ?? 0), 0) : '—'} icon={IconGitPullRequest} tone="blue" />
      </div>

      <section className="dashboard-panel overflow-hidden" aria-labelledby="run-activity-title">
        <div className="table-heading">
          <div>
            <h2 className="panel-title" id="run-activity-title">Run activity</h2>
            {data && (
              <p className="panel-caption">
                Showing {runs.length} of {totalCount} matching runs (page {currentPage} of {totalPages})
              </p>
            )}
          </div>
          {data && (
            <label className="w-full sm:w-64">
              <span className="sr-only">Search by repository, branch, or run ID</span>
              <input
                value={draftQuery}
                onChange={(event) => {
                  const next = event.target.value;
                  setDraftQuery(next);
                  window.clearTimeout(debounceTimerRef.current);
                  debounceTimerRef.current = window.setTimeout(() => {
                    onSearchQueryChange(next.trim());
                  }, 300);
                }}
                type="search"
                placeholder="Search repository or run ID"
                className="field-control"
              />
            </label>
          )}
        </div>

        {data && (
          <div className="table-controls">
            <div className="table-filters" aria-label="Run status filters">
              {FILTERS.map(({ label, value }) => (
                <button
                  type="button"
                  className="table-filter"
                  key={value}
                  aria-pressed={statusFilter === value}
                  onClick={() => onStatusFilterChange(value)}
                >
                  {label}
                </button>
              ))}
            </div>
            {copyError && <p role="alert" className="text-sm text-rose-700">Could not copy the run ID.</p>}
          </div>
        )}

        {!data ? (
          <p className="empty-state panel-caption" role={failed ? undefined : 'status'}>{failed ? 'Run activity is unavailable.' : 'Loading run activity…'}</p>
        ) : runs.length === 0 ? (
          <div className="empty-state border-t border-[var(--line)]">
            <span className="stat-icon"><IconInbox className="size-6" /></span>
            <h3 className="panel-title">{statusFilter !== 'all' || searchQuery ? 'No matching runs' : 'No runs recorded'}</h3>
            {(statusFilter !== 'all' || searchQuery) && (
              <p className="panel-caption">Try a different search or status filter.</p>
            )}
          </div>
        ) : (
          <>
            <div className="table-scroll" tabIndex={0} role="region" aria-label="Run activity table">
              <table className="dashboard-table runs-table" role="table">
                <thead>
                  <tr>
                    <th scope="col">Repository / Run ID</th>
                    <th scope="col">Status</th>
                    <th scope="col">Findings / Plans</th>
                    <th scope="col">Pull requests</th>
                    <th scope="col">Mode / notes</th>
                    <th scope="col"><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => {
                    const terminal = isTerminalRunStatus(run.terminal_status);
                    const loadingThisReport =
                      selectedReportTarget?.runId === run.run_id && reportQuery.isFetching;
                    return (
                      <tr key={run.run_id}>
                        <td data-column="repository">
                          <span className="run-repo" title={run.repo_path}>{run.repo_path?.replace(/^\.\.\//, '') || 'Workspace'}</span>
                          <div className="flex items-center gap-1 flex-wrap">
                            <button
                              type="button"
                              onClick={() => onInspectRun(run.run_id)}
                              className="run-link font-mono text-left"
                              title={`Inspect ${run.run_id}`}
                            >
                              <code className="run-id">{run.run_id}</code>
                            </button>
                            <button type="button" className="inline-grid size-6 place-items-center rounded-md text-slate-500 hover:bg-violet-50 hover:text-violet-800" aria-label={copiedId === run.run_id ? 'Run ID copied' : 'Copy run ID ' + run.run_id} onClick={() => void copyId(run.run_id)}>
                              {copiedId === run.run_id ? <IconCheck className="size-3" /> : <IconCopy className="size-3" />}
                            </button>
                            {run.branch && <span className="text-[11px] font-mono text-slate-500">{run.branch}</span>}
                          </div>
                        </td>
                        <td data-column="status"><RunStatus run={run} /></td>
                        <td data-column="counts">
                          <span className="run-counts">
                            <strong>{run.findings_count}</strong> findings <span aria-hidden="true">·</span> <strong>{run.plans_count}</strong> plans
                            {(run.fixes_applied ?? 0) > 0 && (
                              <> <span aria-hidden="true">·</span> <strong>{run.fixes_applied}</strong> fixes</>
                            )}
                          </span>
                        </td>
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
                          <div className="inline-flex items-center justify-end gap-2">
                            <button
                              type="button"
                              className="dashboard-button whitespace-nowrap"
                              onClick={() => onInspectRun(run.run_id)}
                            >
                              Inspect
                            </button>
                            <button
                              type="button"
                              className="dashboard-button whitespace-nowrap"
                              disabled={reportQuery.isFetching}
                              onClick={() => setSelectedReportTarget({ runId: run.run_id, terminal })}
                            >
                              {loadingThisReport ? (
                                <><span className="size-4 animate-spin rounded-full border-2 border-violet-200 border-t-violet-700" aria-hidden="true" /> Loading…</>
                              ) : (
                                <><IconFileText className="size-4" /> Report</>
                              )}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {pagination && (
              <PaginationBar
                page={currentPage}
                totalItems={totalCount}
                pageSize={pagination.limit}
                loading={refreshing}
                itemLabel="runs"
                onPageChange={onPageChange}
              />
            )}
          </>
        )}
      </section>

      {selectedReportTarget && (
        <ReportModal
          runId={selectedReportTarget.runId}
          markdown={reportQuery.data ?? ''}
          loading={reportQuery.isPending || (reportQuery.isFetching && reportQuery.data === undefined)}
          error={reportQuery.isError}
          onRetry={() => void reportQuery.refetch()}
          onClose={() => setSelectedReportTarget(null)}
        />
      )}
    </div>
  );
}

export default Runs;
