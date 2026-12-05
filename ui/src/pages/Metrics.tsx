/*
ui/src/pages/Metrics.tsx
Executive cost, ROI, AI brief, and security posture dashboard.
*/

import { useEffect, useState } from 'react';
import {
  askExecutiveCopilot,
  fetchExecutiveBrief,
  fetchMetrics,
  type ExecutiveBriefResponse,
  type ExecutiveCopilotResponse,
  type MetricsData,
  type RoiAssumptions,
} from '../api/client';
import { PageHeader, RefreshButton, StatCard } from '../components/Dashboard';
import {
  IconAlertTriangle,
  IconBarChart,
  IconClock,
  IconExternalLink,
  IconScale,
  IconShieldCheck,
} from '../components/Icons';

const DEFAULT_ASSUMPTIONS: RoiAssumptions = {
  engineer_hourly_rate_usd: 125,
  hours_per_verified_fix: 2.5,
  hours_per_deduped_triage: 0.25,
  hours_per_policy_block: 0.5,
};

const ECOSYSTEM_LABELS: Record<string, string> = {
  npm: 'npm',
  pypi: 'PyPI',
  maven: 'Maven',
};

const QUICK_QUESTIONS = [
  'Summarize our current ROI vs LLM spend.',
  'What is causing our pending approval backlog and what should we approve first?',
  'Which repositories or packages carry the highest risk right now?',
];

const valueOrDash = (value: number | null, suffix = '') =>
  value === null ? '—' : `${value}${suffix}`;

const formatUsd = (amount: number | null | undefined, decimals = 2) => {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) return '—';
  if (amount > 0 && amount < 0.01) return `$${amount.toFixed(4)}`;
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals,
  }).format(amount);
};

const formatNumber = (value: number) =>
  new Intl.NumberFormat('en-US').format(value);

const formatDuration = (seconds: number | null) => {
  if (seconds === null) return '—';
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} sec`;
  return `${(seconds / 60).toFixed(1)} min`;
};

export const Metrics: React.FC = () => {
  const [data, setData] = useState<MetricsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [assumptions, setAssumptions] = useState<RoiAssumptions>(DEFAULT_ASSUMPTIONS);
  const [showAssumptions, setShowAssumptions] = useState(false);

  const [brief, setBrief] = useState<ExecutiveBriefResponse | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);

  const [question, setQuestion] = useState('');
  const [copilotLoading, setCopilotLoading] = useState(false);
  const [copilotResponse, setCopilotResponse] = useState<ExecutiveCopilotResponse | null>(null);

  const [showEvalDetails, setShowEvalDetails] = useState(false);

  const loadMetrics = async () => {
    setLoading(true);
    try {
      const next = await fetchMetrics();
      setData(next);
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

  const handleGenerateBrief = async (forceRefresh = false) => {
    setBriefLoading(true);
    try {
      const res = await fetchExecutiveBrief({ forceRefresh, assumptions });
      setBrief(res);
      await loadMetrics();
    } catch (err) {
      setBrief({
        status: 'unavailable',
        error: err instanceof Error ? err.message : 'Failed to reach the executive brief endpoint.',
      });
    } finally {
      setBriefLoading(false);
    }
  };

  const handleAskCopilot = async (promptText?: string) => {
    const query = (promptText ?? question).trim();
    if (!query) return;
    if (promptText) setQuestion(promptText);
    setCopilotLoading(true);
    try {
      const res = await askExecutiveCopilot(query, assumptions);
      setCopilotResponse(res);
      await loadMetrics();
    } catch (err) {
      setCopilotResponse({
        status: 'unavailable',
        error: err instanceof Error ? err.message : 'Failed to reach the executive copilot endpoint.',
      });
    } finally {
      setCopilotLoading(false);
    }
  };

  const header = (
    <PageHeader
      title="Executive cost & security posture"
      description={
        data
          ? `ROI, LLM spend, and remediation posture across ${data.window.run_count} recorded runs and ${data.backlog?.pending_approvals_count ?? 0} pending approvals.`
          : 'Cost savings, LLM spend, remediation throughput, and AI executive insights.'
      }
      action={<RefreshButton refreshing={loading} onRefresh={() => void loadMetrics()} />}
    />
  );

  if (!data) {
    return (
      <div className="dashboard-page">
        {header}
        {loading
          ? <p role="status" className="dashboard-panel empty-state panel-caption">Calculating executive metrics and ROI from run history…</p>
          : <p role="alert" className="dashboard-notice" data-tone="red">{error || 'No metrics are available.'}</p>}
      </div>
    );
  }

  // Live ROI calculation from observed work avoided + user-adjustable assumptions
  const verifiedFixes = data.totals.verified_fixes;
  const dedupedSaved = Math.max(0, data.totals.findings - data.totals.deduped_findings);
  const blockedPlans = data.resolution_distribution.blocked;
  const rawHoursSaved =
    verifiedFixes * assumptions.hours_per_verified_fix +
    dedupedSaved * assumptions.hours_per_deduped_triage +
    blockedPlans * assumptions.hours_per_policy_block;
  const hoursSaved = Number(rawHoursSaved.toFixed(1));
  const grossSavingsUsd = rawHoursSaved * assumptions.engineer_hourly_rate_usd;
  const totalLlmSpendUsd = data.spend?.total_llm_cost_usd ?? 0;
  const netSavingsUsd = grossSavingsUsd - totalLlmSpendUsd;
  const roiMultiple =
    totalLlmSpendUsd > 0 && grossSavingsUsd > 0
      ? Number((grossSavingsUsd / totalLlmSpendUsd).toFixed(1))
      : null;

  const pendingCount = data.backlog?.pending_approvals_count ?? 0;

  const executiveKpis = [
    {
      label: 'Estimated net savings',
      value: formatUsd(netSavingsUsd, 0),
      detail: `${formatUsd(grossSavingsUsd, 0)} engineering value minus ${formatUsd(totalLlmSpendUsd)} LLM spend${roiMultiple ? ` (${roiMultiple}× ROI)` : ''}`,
      icon: IconShieldCheck,
      tone: 'green',
    },
    {
      label: 'Total LLM spend',
      value: data.spend?.cost_recorded ? formatUsd(totalLlmSpendUsd) : '$0.00',
      detail: data.spend?.cost_recorded
        ? `${formatNumber(data.spend.prompt_tokens)} in · ${formatNumber(data.spend.completion_tokens)} generated (${data.spend.llm_calls} calls, ${data.spend.cached_calls} cached)`
        : 'No billed LLM calls recorded in runs yet',
      icon: IconBarChart,
      tone: 'violet',
    },
    {
      label: 'Engineering hours saved',
      value: `${hoursSaved} hrs`,
      detail: `${verifiedFixes} verified fixes · ${dedupedSaved} duplicate triages avoided · ${blockedPlans} policy blocks`,
      icon: IconClock,
      tone: 'blue',
    },
    {
      label: 'Approval backlog & safety',
      value: `${pendingCount} pending`,
      detail: `${valueOrDash(data.kpis.autonomous_fix_rate, '%')} auto-fix · ${data.kpis.policy_violations} policy violations`,
      icon: IconScale,
      tone: 'amber',
    },
  ] as const;

  const distribution = [
    ['Auto tier', data.resolution_distribution.auto, 'bg-violet-600'],
    ['Review tier', data.resolution_distribution.review, 'bg-amber-500'],
    ['Policy blocked', data.resolution_distribution.blocked, 'bg-rose-500'],
    ['Self-corrected', data.resolution_distribution.self_corrected, 'bg-emerald-600'],
  ] as const;
  const largestPlanCount = Math.max(1, ...distribution.map(([, count]) => count));

  const funnelSteps = [
    { label: 'Raw findings ingested', count: data.totals.findings },
    { label: 'Unique root-cause issues', count: data.totals.deduped_findings },
    { label: 'Remediation plans generated', count: data.totals.plans },
    { label: 'Verified fixes delivered', count: data.totals.verified_fixes },
  ];
  const largestFunnel = Math.max(1, ...funnelSteps.map((s) => s.count));

  return (
    <div className="dashboard-page">
      {header}

      {error && <p role="alert" className="dashboard-notice" data-tone="red">{error}</p>}

      {data.data_health?.supabase_status === 'unavailable' && (
        <div className="dashboard-notice" role="status">
          <strong>Supabase run query unavailable — showing local run fallback.</strong>{' '}
          {data.data_health.error ? `(${data.data_health.error})` : ''}
        </div>
      )}

      {data.window.run_count === 0 && pendingCount > 0 && (
        <div className="dashboard-notice" role="status">
          <strong>{pendingCount} remediation plan(s) are awaiting review in Approvals</strong>, while 0 completed workflow checkpoints are stored for this org yet. Review pending approvals in{' '}
          <a href="#/approval" className="run-link font-semibold">Approvals</a> or run a scan to populate verified savings.
        </div>
      )}

      {/* Top Executive KPI Cards */}
      <div className="stat-grid">
        {executiveKpis.map((kpi) => (
          <StatCard key={kpi.label} {...kpi} />
        ))}
      </div>

      {/* ROI Model Assumption Controls */}
      <section className="dashboard-panel panel-body space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="panel-title">Cost-savings model & assumptions</h2>
            <p className="panel-caption">
              Savings estimate uses ${assumptions.engineer_hourly_rate_usd}/hr engineering cost · {assumptions.hours_per_verified_fix}h per verified fix · {assumptions.hours_per_deduped_triage}h per collapsed duplicate · {assumptions.hours_per_policy_block}h per policy block.
            </p>
          </div>
          <button
            type="button"
            className="dashboard-button"
            onClick={() => setShowAssumptions((prev) => !prev)}
          >
            {showAssumptions ? 'Hide assumptions' : 'Tune ROI assumptions'}
          </button>
        </div>

        {showAssumptions && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-slate-100 text-xs">
            <label className="space-y-1">
              <span className="font-semibold text-slate-700 block">Engineer rate (USD/hr)</span>
              <input
                type="number"
                min={0}
                step={5}
                className="field-control"
                value={assumptions.engineer_hourly_rate_usd}
                onChange={(e) => setAssumptions((a) => ({ ...a, engineer_hourly_rate_usd: Math.max(0, Number(e.target.value) || 0) }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700 block">Hours saved / verified fix</span>
              <input
                type="number"
                min={0}
                step={0.25}
                className="field-control"
                value={assumptions.hours_per_verified_fix}
                onChange={(e) => setAssumptions((a) => ({ ...a, hours_per_verified_fix: Math.max(0, Number(e.target.value) || 0) }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700 block">Hours saved / deduped triage</span>
              <input
                type="number"
                min={0}
                step={0.05}
                className="field-control"
                value={assumptions.hours_per_deduped_triage}
                onChange={(e) => setAssumptions((a) => ({ ...a, hours_per_deduped_triage: Math.max(0, Number(e.target.value) || 0) }))}
              />
            </label>
            <label className="space-y-1">
              <span className="font-semibold text-slate-700 block">Hours saved / policy block</span>
              <input
                type="number"
                min={0}
                step={0.1}
                className="field-control"
                value={assumptions.hours_per_policy_block}
                onChange={(e) => setAssumptions((a) => ({ ...a, hours_per_policy_block: Math.max(0, Number(e.target.value) || 0) }))}
              />
            </label>
          </div>
        )}
      </section>

      {/* LLM Executive Brief & Executive Copilot */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="dashboard-panel panel-body space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="panel-title">AI executive brief</h2>
              <p className="panel-caption">
                Synthesizes live ROI, spend, and backlog bottlenecks via your configured LLM.
              </p>
            </div>
            <button
              type="button"
              className="dashboard-button dashboard-button-primary"
              disabled={briefLoading}
              onClick={() => void handleGenerateBrief(Boolean(brief?.brief))}
            >
              {briefLoading ? 'Generating…' : brief?.brief ? 'Refresh brief' : 'Generate AI brief'}
            </button>
          </div>

          {!brief && !briefLoading && (
            <div className="evidence-block text-xs text-slate-600 space-y-1.5">
              <p className="font-semibold text-slate-800">Ready to summarize your security & FinOps posture.</p>
              <p>Click <strong>Generate AI brief</strong> to get an executive summary of spend vs. savings, top risks, and what to approve next.</p>
            </div>
          )}

          {brief?.status === 'unavailable' && (
            <p className="dashboard-notice" data-tone="red">
              Could not generate AI brief: {brief.error || 'LLM provider unavailable.'}
            </p>
          )}

          {brief?.status === 'ok' && brief.brief && (
            <div className="space-y-3 text-xs">
              <div className="evidence-block space-y-2">
                <p className="text-sm font-bold text-slate-900">{brief.brief.headline}</p>
                <p className="text-slate-700 leading-relaxed">{brief.brief.cost_and_roi_takeaway}</p>
              </div>

              {brief.brief.top_risks.length > 0 && (
                <div>
                  <p className="font-bold uppercase tracking-wide text-[10px] text-slate-500 mb-1">Top risks & bottlenecks</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-700">
                    {brief.brief.top_risks.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}

              {brief.brief.recommended_actions.length > 0 && (
                <div>
                  <p className="font-bold uppercase tracking-wide text-[10px] text-slate-500 mb-1">Recommended actions</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-700">
                    {brief.brief.recommended_actions.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>
              )}

              <p className="text-slate-600 bg-violet-50/70 border border-violet-200/70 rounded-lg px-3 py-2">
                <strong className="text-violet-950">Approval focus:</strong> {brief.brief.approval_priority_note}
              </p>

              <p className="text-[11px] text-slate-400">
                {brief.provider}/{brief.model}
                {brief.usage ? ` · ${formatNumber(brief.usage.total_tokens)} tokens (${formatUsd(brief.usage.cost_usd, 4)})` : ''}
                {brief.cached ? ' · cached' : ''}
              </p>
            </div>
          )}
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <div>
            <h2 className="panel-title">Ask VulnFlow (Executive Copilot)</h2>
            <p className="panel-caption">
              Ask questions about spend, cost savings, risk posture, or the approval queue.
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {QUICK_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                disabled={copilotLoading}
                onClick={() => void handleAskCopilot(q)}
                className="table-filter border border-slate-200 bg-slate-50 text-left"
              >
                {q}
              </button>
            ))}
          </div>

          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              void handleAskCopilot();
            }}
          >
            <input
              type="text"
              className="field-control"
              placeholder="e.g. How much have we spent vs saved this month?"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <button
              type="submit"
              className="dashboard-button dashboard-button-primary shrink-0"
              disabled={copilotLoading || !question.trim()}
            >
              {copilotLoading ? 'Thinking…' : 'Ask'}
            </button>
          </form>

          {copilotResponse && copilotResponse.status !== 'ok' && (
            <p className="dashboard-notice" data-tone="red">
              {copilotResponse.error || 'Could not answer question.'}
            </p>
          )}

          {copilotResponse?.status === 'ok' && copilotResponse.answer && (
            <div className="evidence-block space-y-2 text-xs">
              <p className="whitespace-pre-line text-slate-800 leading-relaxed">{copilotResponse.answer}</p>
              <p className="text-[11px] text-slate-400">
                {copilotResponse.provider}/{copilotResponse.model}
                {copilotResponse.usage
                  ? ` · ${formatNumber(copilotResponse.usage.total_tokens)} tokens (${formatUsd(copilotResponse.usage.cost_usd, 4)})`
                  : ''}
              </p>
            </div>
          )}
        </section>
      </div>

      {/* Spend Breakdown & Pending Backlog */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="dashboard-panel panel-body space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="panel-title">LLM spending & efficiency</h2>
            <span className="status-pill" data-tone={data.spend?.cost_recorded ? 'green' : undefined}>
              {data.spend?.cost_recorded ? `${formatUsd(totalLlmSpendUsd)} total` : 'No billed calls yet'}
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Pipeline spend</p>
              <p className="text-base font-bold text-slate-900 mt-1">{formatUsd(data.spend?.pipeline_llm_cost_usd ?? 0)}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Copilot spend</p>
              <p className="text-base font-bold text-slate-900 mt-1">{formatUsd(data.spend?.interactive_spend_usd ?? 0)}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Input tokens</p>
              <p className="text-base font-bold text-slate-900 mt-1">{formatNumber(data.spend?.prompt_tokens ?? 0)}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Generated tokens</p>
              <p className="text-base font-bold text-slate-900 mt-1">{formatNumber(data.spend?.completion_tokens ?? 0)}</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Cost / finding</p>
              <p className="text-base font-bold text-slate-900 mt-1">
                {data.kpis.cost_per_finding_usd === null ? '—' : formatUsd(data.kpis.cost_per_finding_usd, 4)}
              </p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/70">
              <p className="text-[10px] uppercase font-bold text-slate-500">Cost / verified fix</p>
              <p className="text-base font-bold text-slate-900 mt-1">
                {data.spend?.avg_cost_per_verified_fix_usd == null
                  ? '—'
                  : formatUsd(data.spend.avg_cost_per_verified_fix_usd, 4)}
              </p>
            </div>
          </div>

          {data.spend && data.spend.by_provider_model.length > 0 ? (
            <div className="table-scroll">
              <table className="dashboard-table" style={{ minWidth: '100%' }}>
                <thead>
                  <tr>
                    <th>Provider / Model</th>
                    <th>Calls</th>
                    <th>Cached</th>
                    <th>Input</th>
                    <th>Generated</th>
                    <th>Total</th>
                    <th>Spend</th>
                  </tr>
                </thead>
                <tbody>
                  {data.spend.by_provider_model.map((row) => (
                    <tr key={`${row.provider}-${row.model}`}>
                      <td className="font-mono text-xs">{row.provider} / {row.model}</td>
                      <td className="tabular-nums">{row.calls}</td>
                      <td className="tabular-nums">{row.cached_calls}</td>
                      <td className="tabular-nums">{formatNumber(row.prompt_tokens ?? 0)}</td>
                      <td className="tabular-nums">{formatNumber(row.completion_tokens ?? 0)}</td>
                      <td className="tabular-nums">{formatNumber(row.total_tokens)}</td>
                      <td className="font-semibold tabular-nums">{formatUsd(row.cost_usd, 4)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="panel-caption">
              Deterministic rules handled your AUTO/BLOCKED plans at $0 LLM cost. Review-tier LLM enrichments and Executive Brief calls appear here once executed.
            </p>
          )}
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="panel-title">Approval backlog & bottlenecks</h2>
              <p className="panel-caption">
                {pendingCount} pending review{data.backlog?.oldest_pending_age_days != null ? ` · oldest ${data.backlog.oldest_pending_age_days}d` : ''}
              </p>
            </div>
            <a href="#/approval" className="dashboard-button">Review queue</a>
          </div>

          {pendingCount === 0 ? (
            <p className="panel-caption">No remediation plans are waiting on human approval.</p>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="evidence-block space-y-2">
                <p className="font-bold uppercase tracking-wide text-[10px] text-slate-500">Top packages waiting</p>
                {(data.backlog?.top_pending_packages ?? []).map((item) => (
                  <div key={item.package} className="flex justify-between gap-2">
                    <span className="font-mono truncate">{item.package}</span>
                    <strong className="tabular-nums shrink-0">{item.count}</strong>
                  </div>
                ))}
              </div>
              <div className="evidence-block space-y-2">
                <p className="font-bold uppercase tracking-wide text-[10px] text-slate-500">Top repositories waiting</p>
                {(data.backlog?.top_pending_repos ?? []).map((item) => (
                  <div key={item.repo} className="flex justify-between gap-2">
                    <span className="truncate">{item.repo}</span>
                    <strong className="tabular-nums shrink-0">{item.count}</strong>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Remediation Funnel, Plan Distribution & Ecosystems */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Remediation funnel</h2>
          <div className="space-y-3 text-sm">
            {funnelSteps.map((step) => (
              <div key={step.label}>
                <div className="flex justify-between gap-3 mb-1">
                  <span className="text-xs">{step.label}</span>
                  <strong className="tabular-nums text-xs">{step.count}</strong>
                </div>
                <div aria-hidden="true" className="bar-track">
                  <div className="bar-fill bg-sky-600" style={{ width: `${(step.count / largestFunnel) * 100}%` }} />
                </div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-slate-500">
            Deduplication ratio: <strong>{valueOrDash(data.kpis.deduplication_ratio, '×')}</strong> · Avg time to fix: <strong>{formatDuration(data.kpis.avg_time_to_verified_seconds)}</strong>
          </p>
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Plan distribution</h2>
          <div className="space-y-3 text-sm">
            {distribution.map(([label, value, color]) => (
              <div key={label}>
                <div className="flex justify-between gap-3 mb-1">
                  <span className="text-xs">{label}</span>
                  <strong className="tabular-nums text-xs">{value}</strong>
                </div>
                <div aria-hidden="true" className="bar-track">
                  <div className={`bar-fill ${color}`} style={{ width: `${(value / largestPlanCount) * 100}%` }} />
                </div>
              </div>
            ))}
          </div>
          <p className="text-[11px] text-slate-500">
            Verification pass rate: <strong>{valueOrDash(data.kpis.verification_pass_rate, '%')}</strong> ({data.kpis.bad_fix_rate === null ? 'no failed patches' : `${data.kpis.bad_fix_rate}% bad-fix`})
          </p>
        </section>

        <section className="dashboard-panel panel-body space-y-4">
          <h2 className="panel-title">Ecosystem breakdown</h2>
          {data.ecosystems.length === 0 ? (
            <p className="text-xs text-slate-500">No ecosystem evidence has been recorded in run history yet.</p>
          ) : (
            <div className="space-y-3 text-sm">
              {data.ecosystems.map((ecosystem) => (
                <div key={ecosystem.name}>
                  <div className="flex justify-between flex-wrap gap-x-3 mb-1 text-xs">
                    <span>{ECOSYSTEM_LABELS[ecosystem.name.toLowerCase()] ?? ecosystem.name}</span>
                    <span className="font-semibold tabular-nums">
                      {ecosystem.percentage}% <span className="panel-caption">· {ecosystem.plans} plans</span>
                    </span>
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

      {/* Repository Breakdown */}
      {data.repositories && data.repositories.length > 0 && (
        <section className="dashboard-panel">
          <div className="table-heading">
            <div>
              <h2 className="panel-title">Repository posture</h2>
              <p className="panel-caption">Remediation volume, verified fixes, and pending approvals by repository.</p>
            </div>
          </div>
          <div className="table-scroll">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th>Repository</th>
                  <th>Runs</th>
                  <th>Findings</th>
                  <th>Plans</th>
                  <th>Verified fixes</th>
                  <th>Pending approval</th>
                  <th>Blocked</th>
                </tr>
              </thead>
              <tbody>
                {data.repositories.map((repo) => (
                  <tr key={repo.repo}>
                    <td className="font-semibold">{repo.repo}</td>
                    <td className="tabular-nums">{repo.runs}</td>
                    <td className="tabular-nums">{repo.findings}</td>
                    <td className="tabular-nums">{repo.plans}</td>
                    <td className="tabular-nums text-emerald-700 font-semibold">{repo.verified_fixes}</td>
                    <td className="tabular-nums text-amber-700 font-semibold">{repo.pending_approvals}</td>
                    <td className="tabular-nums text-rose-700 font-semibold">{repo.blocked}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Secondary: Offline CI Benchmark & Recent Run Traces */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="dashboard-panel panel-body space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="panel-title">Offline CI benchmark suite</h2>
              <p className="panel-caption">
                {data.evaluation
                  ? `${data.evaluation.passed_scenarios ?? 0}/${data.evaluation.total_scenarios ?? 0} synthetic scenarios passed (${data.evaluation.pass_rate ?? 0}%) · ${data.evaluation.artifact}`
                  : 'Not generated yet (`make eval`).'}
              </p>
            </div>
            {data.evaluation?.metrics && (
              <button
                type="button"
                className="dashboard-button"
                onClick={() => setShowEvalDetails((v) => !v)}
              >
                {showEvalDetails ? 'Hide scenarios' : 'Inspect scenarios'}
              </button>
            )}
          </div>

          {showEvalDetails && data.evaluation?.metrics && (
            <div className="space-y-3 pt-2 border-t border-slate-100">
              <div className="grid grid-cols-3 gap-2 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70">
                  <p className="text-[10px] uppercase font-bold text-slate-500">Auto-Fix</p>
                  <p className="font-bold text-emerald-700 mt-0.5">{valueOrDash(data.evaluation.metrics.auto_fix_rate, '%')}</p>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70">
                  <p className="text-[10px] uppercase font-bold text-slate-500">Dedupe</p>
                  <p className="font-bold text-sky-700 mt-0.5">{valueOrDash(data.evaluation.metrics.dedupe_ratio, '×')}</p>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200/70">
                  <p className="text-[10px] uppercase font-bold text-slate-500">Bad-Fix</p>
                  <p className="font-bold text-slate-900 mt-0.5">{valueOrDash(data.evaluation.metrics.bad_fix_rate, '%')}</p>
                </div>
              </div>
              {data.evaluation.scenarios && data.evaluation.scenarios.length > 0 && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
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
        </div>

        <div className="dashboard-panel panel-body space-y-3">
          <h2 className="panel-title">Recent run traces</h2>
          {!data.recent_runs.length && <p className="panel-caption">No recent runs recorded.</p>}
          <div className="divide-y divide-slate-100">
            {data.recent_runs.slice(0, 5).map((run) => (
              <div key={run.run_id} className="py-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs">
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
    </div>
  );
};

export default Metrics;
