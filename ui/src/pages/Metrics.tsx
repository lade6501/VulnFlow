/*
ui/src/pages/Metrics.tsx
Dashboard page showing evidence-backed remediation, verification, and evaluation metrics.
*/

import { useEffect, useState } from 'react';
import { fetchMetrics, type MetricsData } from '../api/client';
import {
  IconAlertTriangle,
  IconBarChart,
  IconCheckCircle,
  IconExternalLink,
  IconRefresh,
  IconShield,
} from '../components/Icons';

const valueOrDash = (value: number | null, suffix = '') => value === null ? '—' : `${value}${suffix}`;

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

  if (loading && !data) {
    return (
      <div className="bg-white rounded-xl border border-slate-200 p-12 text-center text-slate-500 shadow-2xs">
        <div className="inline-block animate-spin rounded-full h-7 w-7 border-2 border-slate-300 border-t-sky-600 mb-3" />
        <p className="text-xs font-medium text-slate-600">Calculating metrics from persisted run evidence...</p>
      </div>
    );
  }

  if (!data) {
    return (
      <div role="alert" className="bg-rose-50 rounded-xl border border-rose-200 p-8 text-center text-sm text-rose-900">
        {error || 'No metrics are available.'}
      </div>
    );
  }

  const kpis = [
    {
      label: 'Autonomous Fix Rate',
      value: valueOrDash(data.kpis.autonomous_fix_rate, '%'),
      detail: `${data.totals.verified_auto_fixes} verified / ${data.totals.attempted_auto_fixes} attempted AUTO-tier plans`,
      color: 'text-emerald-600',
    },
    {
      label: 'Deduplication Ratio',
      value: valueOrDash(data.kpis.deduplication_ratio, 'x'),
      detail: `${data.totals.findings} findings → ${data.totals.deduped_findings} unique`,
      color: 'text-sky-600',
    },
    {
      label: 'Avg Time to Verified Fix',
      value: formatDuration(data.kpis.avg_time_to_verified_seconds),
      detail: 'First-to-last audit event for verified patched runs',
      color: 'text-purple-600',
    },
    {
      label: 'Verification Pass Rate',
      value: valueOrDash(data.kpis.verification_pass_rate, '%'),
      detail: `${data.kpis.bad_fix_rate ?? 0}% bad-fix rate`,
      color: 'text-teal-600',
    },
  ];

  const distribution = [
    ['Auto tier', data.resolution_distribution.auto, 'bg-emerald-50/60 border-emerald-100 text-emerald-950'],
    ['Review tier', data.resolution_distribution.review, 'bg-amber-50/60 border-amber-100 text-amber-950'],
    ['Policy blocked', data.resolution_distribution.blocked, 'bg-rose-50/60 border-rose-100 text-rose-950'],
    ['Self-corrected', data.resolution_distribution.self_corrected, 'bg-purple-50/60 border-purple-100 text-purple-950'],
  ] as const;

  return (
    <div className="space-y-6 max-w-6xl mx-auto">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight text-slate-900 flex items-center gap-2">
            <IconBarChart className="w-5 h-5 text-slate-700" />
            <span>Remediation &amp; Governance Metrics</span>
          </h2>
          <p className="text-xs text-slate-500 mt-1">
            Calculated from {data.window.run_count} persisted runs. No sample or fallback values are included.
          </p>
        </div>
        <button onClick={() => void loadMetrics()} disabled={loading} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white text-slate-700 border border-slate-200 shadow-2xs hover:bg-slate-50 disabled:opacity-60 cursor-pointer">
          <IconRefresh className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-sky-600' : 'text-slate-400'}`} />
          Recalculate
        </button>
      </div>

      {error && <p role="alert" className="text-xs text-rose-800">{error}</p>}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {kpis.map((kpi) => (
          <div key={kpi.label} className="bg-white rounded-xl border border-slate-200 p-4 shadow-2xs space-y-2">
            <p className="text-[11px] uppercase font-bold text-slate-500 tracking-wider">{kpi.label}</p>
            <p className={`text-2xl font-extrabold tracking-tight ${kpi.color}`}>{kpi.value}</p>
            <p className="text-[11px] text-slate-400 font-medium">{kpi.detail}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-2xs space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <IconCheckCircle className="w-4 h-4 text-emerald-600" />
            <span>Plan Distribution</span>
          </h3>
          <div className="space-y-2.5 text-xs">
            {distribution.map(([label, value, classes]) => (
              <div key={label} className={`flex items-center justify-between p-2.5 rounded-lg border ${classes}`}>
                <span className="font-medium">{label}</span>
                <span className="font-bold">{value} plans</span>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-2xs space-y-4">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <IconShield className="w-4 h-4 text-sky-600" />
            <span>Ecosystem Breakdown</span>
          </h3>
          {data.ecosystems.length === 0 ? (
            <p className="text-xs text-slate-500">No ecosystem evidence has been recorded.</p>
          ) : (
            <div className="space-y-3.5 text-xs">
              {data.ecosystems.map((ecosystem) => (
                <div key={ecosystem.name}>
                  <div className="flex justify-between font-medium text-slate-700 mb-1">
                    <span className="capitalize">{ecosystem.name}</span>
                    <span className="font-bold text-slate-900">{ecosystem.percentage}% · {ecosystem.plans} plans</span>
                  </div>
                  <div className="w-full bg-slate-100 rounded-full h-1.5 overflow-hidden">
                    <div className="bg-sky-600 h-1.5 rounded-full" style={{ width: `${Math.min(ecosystem.percentage, 100)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white rounded-xl border border-slate-200 p-4">
          <p className="text-[11px] uppercase font-bold text-slate-500">Policy violations</p>
          <p className={`text-xl font-bold mt-1 ${data.kpis.policy_violations === 0 ? 'text-emerald-700' : 'text-rose-700'}`}>{data.kpis.policy_violations}</p>
          <p className="text-[11px] text-slate-400 mt-1">Blocked plans that reached patch execution</p>
        </div>
        <div className="bg-white rounded-xl border border-slate-200 p-4">
          <p className="text-[11px] uppercase font-bold text-slate-500">Cost per finding</p>
          <p className="text-xl font-bold text-slate-900 mt-1">{data.kpis.cost_per_finding_usd === null ? 'Not recorded' : `$${data.kpis.cost_per_finding_usd}`}</p>
          <p className="text-[11px] text-slate-400 mt-1">Shown only when run evidence contains LLM cost</p>
        </div>
        <div className={`rounded-xl border p-4 ${data.evaluation ? 'bg-emerald-50 border-emerald-200' : 'bg-amber-50 border-amber-200'}`}>
          <p className="text-[11px] uppercase font-bold text-slate-600">F35 evaluation harness</p>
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
        <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-2xs space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-slate-900">F35 Evaluation Suite Metrics</h3>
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

      <div className="bg-white rounded-xl border border-slate-200 p-5 shadow-2xs space-y-3">
        <h3 className="text-sm font-bold text-slate-900">Recent run traces</h3>
        <div className="divide-y divide-slate-100">
          {data.recent_runs.slice(0, 5).map((run) => (
            <div key={run.run_id} className="py-2.5 flex items-center justify-between gap-3 text-xs">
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
