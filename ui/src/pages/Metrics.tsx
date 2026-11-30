/*
ui/src/pages/Metrics.tsx
Dashboard page showing evidence-backed remediation, verification, and evaluation metrics.
*/

import { useEffect, useState } from 'react';
import { fetchMetrics, type MetricsData } from '../api/client';
import { PageHeader, RefreshButton, StatCard } from '../components/Dashboard';
import {
  IconAlertTriangle,
  IconBarChart,
  IconCheckCircle,
  IconClock,
  IconExternalLink,
  IconNetwork,
} from '../components/Icons';

const valueOrDash = (value: number | null, suffix = '') => value === null ? '—' : `${value}${suffix}`;
const ECOSYSTEM_LABELS: Record<string, string> = { npm: 'npm', pypi: 'PyPI', maven: 'Maven' };

const formatDuration = (seconds: number | null) => {
  if (seconds === null) return '—';
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} sec`;
  return `${(seconds / 60).toFixed(1)} min`;
};

export const Metrics: React.FC = () => {
  const [data, setData] = useState<MetricsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadMetrics = async () => {
    setLoading(true);
    try {
      setData(await fetchMetrics());
      setError(null);
    } catch {
      setError('Could not load metrics from the VulnFlow API.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const initialLoad = setTimeout(() => void loadMetrics(), 0);
    return () => clearTimeout(initialLoad);
  }, []);

  const header = (
    <PageHeader
      title="Security metrics"
      description={data ? `Remediation and verification results from ${data.window.run_count} recorded runs.` : 'Remediation, verification, and evaluation results.'}
      action={<RefreshButton refreshing={loading} onRefresh={() => void loadMetrics()} />}
    />
  );

  if (!data) {
    return (
      <div className="dashboard-page">
        {header}
        {loading
          ? <p role="status" className="dashboard-panel empty-state panel-caption">Calculating metrics from run history…</p>
          : <p role="alert" className="dashboard-notice" data-tone="red">{error || 'No metrics are available.'}</p>}
      </div>
    );
  }

  const kpis = [
    {
      label: 'Autonomous fix rate',
      value: valueOrDash(data.kpis.autonomous_fix_rate, '%'),
      detail: `${data.totals.verified_auto_fixes} of ${data.totals.attempted_auto_fixes} attempted auto-tier fixes verified`,
      icon: IconBarChart,
      tone: 'violet',
    },
    {
      label: 'Deduplication ratio',
      value: valueOrDash(data.kpis.deduplication_ratio, '×'),
      detail: `${data.totals.findings} findings → ${data.totals.deduped_findings} unique`,
      icon: IconNetwork,
      tone: 'blue',
    },
    {
      label: 'Time to verified fix',
      value: formatDuration(data.kpis.avg_time_to_verified_seconds),
      detail: 'Average for verified patched runs',
      icon: IconClock,
      tone: 'amber',
    },
    {
      label: 'Verification pass rate',
      value: valueOrDash(data.kpis.verification_pass_rate, '%'),
      detail: data.kpis.bad_fix_rate === null ? 'Bad-fix rate unavailable' : `${data.kpis.bad_fix_rate}% bad-fix rate`,
      icon: IconCheckCircle,
      tone: 'green',
    },
  ] as const;

  const distribution = [
    ['Auto tier', data.resolution_distribution.auto, 'bg-violet-600'],
    ['Review tier', data.resolution_distribution.review, 'bg-amber-500'],
    ['Policy blocked', data.resolution_distribution.blocked, 'bg-rose-500'],
    ['Self-corrected', data.resolution_distribution.self_corrected, 'bg-emerald-600'],
  ] as const;
  const largestPlanCount = Math.max(1, ...distribution.map(([, count]) => count));

  return (
    <div className="dashboard-page">
      {header}

      {error && <p role="alert" className="dashboard-notice" data-tone="red">{error}</p>}

      <div className="stat-grid">
        {kpis.map((kpi) => (
          <StatCard key={kpi.label} {...kpi} />
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Plan distribution</h2>
          <div className="space-y-3.5 text-sm">
            {distribution.map(([label, value, color]) => (
              <div key={label}>
                <div className="flex justify-between gap-3 mb-1.5">
                  <span>{label}</span>
                  <strong className="tabular-nums">{value}</strong>
                </div>
                <div aria-hidden="true" className="bar-track"><div className={`bar-fill ${color}`} style={{ width: `${value / largestPlanCount * 100}%` }} /></div>
              </div>
            ))}
          </div>
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Ecosystem breakdown</h2>
          {data.ecosystems.length === 0 ? (
            <p className="text-xs text-slate-500">No ecosystem evidence has been recorded.</p>
          ) : (
            <div className="space-y-3.5 text-sm">
              {data.ecosystems.map((ecosystem) => (
                <div key={ecosystem.name}>
                  <div className="flex justify-between flex-wrap gap-x-3 mb-1.5">
                    <span>{ECOSYSTEM_LABELS[ecosystem.name.toLowerCase()] ?? ecosystem.name}</span>
                    <span className="font-semibold tabular-nums">{ecosystem.percentage}% <span className="panel-caption">· {ecosystem.plans} plans</span></span>
                  </div>
                  <div aria-hidden="true" className="bar-track">
                    <div className="bar-fill" style={{ width: `${Math.min(ecosystem.percentage, 100)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="dashboard-panel panel-body">
          <p className="text-[11px] uppercase font-bold text-slate-500">Policy violations</p>
          <p className={`text-xl font-bold mt-1 ${data.kpis.policy_violations === 0 ? 'text-emerald-700' : 'text-rose-700'}`}>{data.kpis.policy_violations}</p>
          <p className="text-[11px] text-slate-400 mt-1">Blocked plans that reached patch execution</p>
        </div>
        <div className="dashboard-panel panel-body">
          <p className="text-[11px] uppercase font-bold text-slate-500">Cost per finding</p>
          <p className="text-xl font-bold text-slate-900 mt-1">{data.kpis.cost_per_finding_usd === null ? 'Not recorded' : `$${data.kpis.cost_per_finding_usd}`}</p>
          <p className="text-[11px] text-slate-400 mt-1">Shown only when run evidence contains LLM cost</p>
        </div>
        <div className="dashboard-panel panel-body">
          <p className="text-[11px] uppercase font-bold text-slate-600">Evaluation suite</p>
          <p className="text-sm font-bold text-slate-900 mt-1">
            {data.evaluation
              ? `${data.evaluation.passed_scenarios ?? 0}/${data.evaluation.total_scenarios ?? 0} scenarios passed (${data.evaluation.pass_rate ?? 0}%)`
              : 'Not generated yet'}
          </p>
          <p className="text-[11px] text-slate-600 mt-1 truncate" title={data.evaluation ? data.evaluation.artifact : undefined}>
            {data.evaluation ? data.evaluation.artifact : 'Run `make eval` to generate evaluation metrics.'}
          </p>
        </div>
      </div>

      {data.evaluation?.metrics && (
        <div className="dashboard-panel panel-body space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <h2 className="panel-title">Evaluation results</h2>
              <p className="text-[11px] text-slate-500">
                Generated {data.evaluation.generated_at ? new Date(data.evaluation.generated_at).toLocaleString() : 'recently'} from {data.evaluation.total_scenarios ?? 0} scenarios.
              </p>
            </div>
            <span className="self-start sm:self-auto px-2.5 py-0.5 rounded-full text-xs font-bold bg-emerald-50 text-emerald-700 border border-emerald-200">
              {data.evaluation.pass_rate ?? 0}% Pass Rate
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Auto-Fix Rate</p>
              <p className="text-base font-bold text-emerald-700 mt-1">{valueOrDash(data.evaluation.metrics.auto_fix_rate, '%')}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Dedupe Ratio</p>
              <p className="text-base font-bold text-sky-700 mt-1">{valueOrDash(data.evaluation.metrics.dedupe_ratio, 'x')}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Time to Fix</p>
              <p className="text-base font-bold text-purple-700 mt-1">{formatDuration(data.evaluation.metrics.avg_time_to_verified_seconds)}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Policy Violations</p>
              <p className="text-base font-bold text-slate-900 mt-1">{data.evaluation.metrics.policy_violations}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Bad-Fix Rate</p>
              <p className="text-base font-bold text-slate-900 mt-1">{valueOrDash(data.evaluation.metrics.bad_fix_rate, '%')}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Cost / Finding</p>
              <p className="text-base font-bold text-slate-900 mt-1">{data.evaluation.metrics.cost_per_finding_usd === null ? '—' : `$${data.evaluation.metrics.cost_per_finding_usd}`}</p>
            </div>
          </div>

          {data.evaluation.scenarios && data.evaluation.scenarios.length > 0 && (
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 pt-1">
              {data.evaluation.scenarios.map((sc) => (
                <div key={sc.id} className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-slate-200/80 bg-slate-50/60 text-xs">
                  <div className="min-w-0">
                    <p className="font-mono font-semibold text-slate-800 truncate">{sc.id}</p>
                    <p className="text-[10px] text-slate-500 truncate">{sc.details}</p>
                  </div>
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold shrink-0 ${sc.passed ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'}`}>
                    {sc.passed ? 'PASS' : 'FAIL'}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div className="dashboard-panel panel-body space-y-3">
        <h2 className="panel-title">Recent run traces</h2>
        {!data.recent_runs.length && <p className="panel-caption">No recent runs recorded.</p>}
        <div className="divide-y divide-slate-100">
          {data.recent_runs.slice(0, 5).map((run) => (
            <div key={run.run_id} className="py-2.5 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs">
              <div>
                <span className="font-mono font-semibold text-slate-800">{run.run_id}</span>
                <span className="ml-2 text-slate-500">{run.terminal_status.replaceAll('_', ' ')}</span>
              </div>
              {run.trace_url ? (
                <a href={run.trace_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sky-700 hover:text-sky-900 font-semibold">
                  Open trace <IconExternalLink className="w-3 h-3" />
                </a>
              ) : (
                <span className="text-slate-400 inline-flex items-center gap-1"><IconAlertTriangle className="w-3 h-3" /> Trace backend not configured</span>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default Metrics;
