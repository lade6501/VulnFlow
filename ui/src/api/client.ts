/*
ui/src/api/client.ts
Frontend HTTP client for communicating with VulnFlow API endpoints.
Caching, request deduplication, and invalidation are managed by TanStack Query.
*/

import { queryClient, queryKeys } from './queryClient';

export interface RunSummary {
  run_id: string;
  terminal_status: string;
  exit_code: number | null;
  repo_path?: string;
  branch?: string | null;
  mode?: string;
  ecosystem?: string | null;
  findings_count: number;
  deduped_findings_count?: number;
  root_cause_count?: number;
  plans_count: number;
  approved_count?: number;
  pending_count?: number;
  fixes_applied?: number;
  prs_count: number;
  prs?: Array<{ title?: string; branch?: string; pr_url?: string; status?: string }>;
  severity_summary?: Record<string, number>;
  blocking_reason?: string | null;
  reconcile_outcome?: string | null;
  has_report?: boolean;
  trace_url?: string | null;
  created_at?: number;
  updated_at?: number;
}

export interface PaginationMeta {
  page: number;
  limit: number;
  offset: number;
  total: number;
  total_pages: number;
  has_next: boolean;
  has_prev: boolean;
}

export interface RunListPage {
  runs: RunSummary[];
  pagination: PaginationMeta;
}

export interface RunOverview extends RunSummary {
  scanner?: string;
  current_node?: string | null;
  error?: string | null;
  exception_ticket?: Record<string, unknown> | null;
  reconcile_outcomes?: Record<string, string>;
  plan_lifecycles?: Record<string, string>;
}

export interface RunFindingItem {
  id?: string;
  type?: string;
  scanner?: string;
  package?: string;
  version?: string;
  severity?: string;
  cve?: string[];
  fix_versions?: string[];
  location?: { file_path?: string; line?: number; dependency_path?: string[] };
}

export interface PlanItem {
  id: string;
  root_cause_id: string;
  target_package?: string;
  target_version?: string;
  action: string;
  risk_tier: string;
  requires_approval: boolean;
  lifecycle_status?: string;
  policy_status?: string;
  policy_result?: { status?: string; reason?: string; rule_matched?: string };
  rationale?: string;
  findings_count?: number;
  finding_ids?: string[];
}

export interface PaginatedSection<T> {
  run_id: string;
  items: T[];
  total: number;
  offset: number;
  limit: number;
}

export interface RunLogsSection {
  run_id: string;
  patches: Array<{
    plan_id?: string;
    branch?: string;
    file_path?: string;
    diff?: string;
    summary?: string;
  }>;
  test_results: Array<Record<string, unknown>>;
  created_branches: string[];
  total: number;
  offset: number;
  limit: number;
}

export interface RunVerificationSection {
  run_id: string;
  items: Array<{
    branch?: string;
    verified?: boolean;
    rescan_clean?: boolean;
    details?: string;
    remaining_finding_ids?: string[];
    new_finding_ids?: string[];
  }>;
  reconciliations: Array<Record<string, unknown>>;
  total: number;
  offset: number;
  limit: number;
}

export interface RunAuditEvent {
  timestamp?: number | string;
  node?: string;
  event_type?: string;
  actor?: string;
  payload?: Record<string, unknown>;
}

export const API_BASE =
  import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.DEV ? 'http://localhost:8000' : '');

export interface FetchRunsParams {
  page?: number;
  limit?: number;
  status?: string;
  repo?: string;
  q?: string;
}

export async function fetchRunsPage(
  params: FetchRunsParams = {},
  signal?: AbortSignal,
): Promise<RunListPage> {
  const page = params.page ?? 1;
  const limit = params.limit ?? 10;
  const search = new URLSearchParams();
  search.set('page', String(page));
  search.set('limit', String(limit));
  if (params.status && params.status !== 'all') search.set('status', params.status);
  if (params.repo?.trim()) search.set('repo', params.repo.trim());
  if (params.q?.trim()) search.set('q', params.q.trim());

  const res = await fetch(`${API_BASE}/api/runs?${search.toString()}`, { signal });
  if (!res.ok) throw new Error(`Runs request failed (${res.status})`);
  const data = await res.json();
  if (!Array.isArray(data.runs)) throw new Error('Invalid run list');
  const total = typeof data.pagination?.total === 'number' ? data.pagination.total : data.runs.length;
  return {
    runs: data.runs,
    pagination: data.pagination ?? {
      page,
      limit,
      offset: (page - 1) * limit,
      total,
      total_pages: Math.max(1, Math.ceil(total / limit)),
      has_next: false,
      has_prev: page > 1,
    },
  };
}

export async function fetchRuns(limit: number = 10, signal?: AbortSignal): Promise<RunSummary[]> {
  const page = await fetchRunsPage({ page: 1, limit }, signal);
  return page.runs;
}

export function isTerminalRunStatus(status?: string | null): boolean {
  return Boolean(status && status !== 'queued' && status !== 'running');
}

export async function fetchRunOverview(
  runId: string,
  signal?: AbortSignal,
): Promise<RunOverview> {
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/overview`, { signal });
  if (!res.ok) throw new Error(`Run overview request failed (${res.status})`);
  return res.json() as Promise<RunOverview>;
}

export async function fetchRunFindings(
  runId: string,
  params: { page?: number; limit?: number; severity?: string } = {},
  signal?: AbortSignal,
): Promise<PaginatedSection<RunFindingItem>> {
  const limit = params.limit ?? 10;
  const offset = ((params.page ?? 1) - 1) * limit;
  const search = new URLSearchParams({ offset: String(offset), limit: String(limit) });
  if (params.severity && params.severity !== 'all') search.set('severity', params.severity);
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/findings?${search.toString()}`, { signal });
  if (!res.ok) throw new Error(`Findings request failed (${res.status})`);
  return res.json() as Promise<PaginatedSection<RunFindingItem>>;
}

export async function fetchRunPlans(
  runId: string,
  params: { page?: number; limit?: number } = {},
  signal?: AbortSignal,
): Promise<PaginatedSection<PlanItem>> {
  const limit = params.limit ?? 10;
  const offset = ((params.page ?? 1) - 1) * limit;
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/plans?offset=${offset}&limit=${limit}`, { signal });
  if (!res.ok) throw new Error(`Plans request failed (${res.status})`);
  return res.json() as Promise<PaginatedSection<PlanItem>>;
}

export async function fetchRunLogs(
  runId: string,
  params: { page?: number; limit?: number } = {},
  signal?: AbortSignal,
): Promise<RunLogsSection> {
  const limit = params.limit ?? 10;
  const offset = ((params.page ?? 1) - 1) * limit;
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/logs?offset=${offset}&limit=${limit}`, { signal });
  if (!res.ok) throw new Error(`Logs request failed (${res.status})`);
  return res.json() as Promise<RunLogsSection>;
}

export async function fetchRunVerification(
  runId: string,
  params: { page?: number; limit?: number } = {},
  signal?: AbortSignal,
): Promise<RunVerificationSection> {
  const limit = params.limit ?? 10;
  const offset = ((params.page ?? 1) - 1) * limit;
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/verification?offset=${offset}&limit=${limit}`, { signal });
  if (!res.ok) throw new Error(`Verification request failed (${res.status})`);
  return res.json() as Promise<RunVerificationSection>;
}

export async function fetchRunAudit(
  runId: string,
  params: { page?: number; limit?: number } = {},
  signal?: AbortSignal,
): Promise<PaginatedSection<RunAuditEvent>> {
  const limit = params.limit ?? 10;
  const offset = ((params.page ?? 1) - 1) * limit;
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/audit?offset=${offset}&limit=${limit}`, { signal });
  if (!res.ok) throw new Error(`Audit history request failed (${res.status})`);
  return res.json() as Promise<PaginatedSection<RunAuditEvent>>;
}

export async function fetchRunReport(
  runId: string,
  signal?: AbortSignal,
): Promise<string> {
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/report`, { signal });
  if (!res.ok) throw new Error(`Report request failed (${res.status})`);
  const data = await res.json();
  return typeof data.report === 'string' ? data.report : '';
}

export interface PendingApprovalItem {
  id: string;
  approvalRequestId?: string;
  repo: string;
  runId?: string | null;
  targetPackage: string;
  displayTitle?: string | null;
  filePath?: string | null;
  currentVersion: string;
  proposedVersion: string;
  action: string;
  riskTier: string;
  ecosystem?: string | null;
  reason?: string;
  rationale?: string;
  diff?: string;
  requiredGroups?: string[];
  satisfiedGroups?: string[];
  coupledPlanIds?: string[];
  coupledPackages?: string[];
  sharedDependencies?: string[];
  coupledReason?: string | null;
  createdAt?: string;
}

export interface ApprovalDecisionHistoryItem {
  reviewer: string;
  reviewerGroup: string;
  approved: boolean;
  reason: string;
  createdAt?: string;
}

export interface PendingApprovalDetail extends PendingApprovalItem {
  reason: string;
  rationale: string;
  diff: string;
  status: string;
  decisions?: ApprovalDecisionHistoryItem[];
}

export interface ApprovalQueue {
  plans: PendingApprovalItem[];
  count?: number;
  supabase_status?: 'checked' | 'unavailable' | 'not_configured';
  organization_slug?: string | null;
  recorded_pending_runs?: number;
}

export async function fetchApprovalSummary(
  repo?: string,
  signal?: AbortSignal,
): Promise<ApprovalQueue> {
  const url = repo
    ? `${API_BASE}/api/approvals/summary?repo=${encodeURIComponent(repo)}`
    : `${API_BASE}/api/approvals/summary`;
  const res = await fetch(url, { signal });
  if (!res.ok) throw new Error(`Approval summary request failed (${res.status})`);
  const data = await res.json();
  if (!Array.isArray(data.plans)) throw new Error('Invalid approval summary list');
  return data;
}

export async function fetchApprovalDetail(
  planId: string,
  repo?: string,
  signal?: AbortSignal,
): Promise<PendingApprovalDetail> {
  const qs = repo ? `?repo=${encodeURIComponent(repo)}` : '';
  const res = await fetch(`${API_BASE}/api/approvals/${encodeURIComponent(planId)}${qs}`, { signal });
  if (!res.ok) throw new Error(`Approval detail request failed (${res.status})`);
  return res.json() as Promise<PendingApprovalDetail>;
}

export async function fetchPendingApprovals(repo?: string, signal?: AbortSignal): Promise<ApprovalQueue> {
  return fetchApprovalSummary(repo, signal);
}

export interface EventsConfig {
  sse_enabled: boolean;
  supabase_realtime_bridge: boolean;
  supabase_url?: string | null;
  supabase_anon_key?: string | null;
}

export async function fetchEventsConfig(signal?: AbortSignal): Promise<EventsConfig> {
  const res = await fetch(`${API_BASE}/api/events/config`, { signal });
  if (!res.ok) throw new Error(`Events config request failed (${res.status})`);
  return res.json() as Promise<EventsConfig>;
}

export interface AuthSessionUser {
  user_id: string;
  email: string;
  email_verified: boolean;
  provider: string;
  name?: string | null;
  groups?: string[];
}

export interface AuthSessionState {
  authenticated: boolean;
  required: boolean;
  mode: string;
  backend: string;
  login_method: string;
  user: AuthSessionUser | null;
}

export async function fetchAuthSession(signal?: AbortSignal): Promise<AuthSessionState> {
  const res = await fetch(`${API_BASE}/api/auth/session`, { credentials: 'include', signal });
  if (!res.ok) throw new Error(`Auth session request failed (${res.status})`);
  return res.json() as Promise<AuthSessionState>;
}

export function getSsoLoginUrl(nextPath: string = '/#/approval', provider?: string): string {
  const params = new URLSearchParams({ next: nextPath });
  if (provider) params.set('provider', provider);
  return `${API_BASE}/api/auth/login?${params.toString()}`;
}

export async function sendEmailOtp(email: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch(`${API_BASE}/api/auth/otp/send`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email }),
  });
  const data = await res.json().catch(() => ({}));
  return res.ok ? { ok: true } : { ok: false, error: typeof data.error === 'string' ? data.error : 'Failed to send code' };
}

export async function verifyEmailOtp(email: string, code: string): Promise<{ ok: boolean; error?: string }> {
  const res = await fetch(`${API_BASE}/api/auth/otp/verify`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email, code }),
  });
  const data = await res.json().catch(() => ({}));
  return res.ok ? { ok: true } : { ok: false, error: typeof data.error === 'string' ? data.error : 'Verification failed' };
}

export async function logoutSsoSession(): Promise<void> {
  await fetch(`${API_BASE}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  });
}

export interface WorkflowDispatchInfo {
  status?: string;
  status_code?: number;
  reason?: string;
  error?: string;
  details?: string | null;
  repository?: string;
  workflow_id?: string;
  ref?: string;
}

export async function submitPlanApproval(
  planId: string,
  approved: boolean,
  reviewer: string = 'security-lead',
  reason: string = '',
  reviewerGroup: string = 'security',
  repoPath?: string,
  apiToken?: string
): Promise<{
  ok: boolean;
  status: string;
  terminalStatus?: string;
  resumeMode?: string;
  workflowDispatch?: WorkflowDispatchInfo | null;
  error?: string;
}> {
  const trimmedReason = reason.trim();
  if (!trimmedReason) {
    return { ok: false, status: 'validation_error', error: 'Approval or rejection message is required.' };
  }
  try {
    const res = await fetch(`${API_BASE}/api/approvals/${planId}`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}),
      },
      body: JSON.stringify({
        approved,
        reviewer,
        reviewer_group: reviewerGroup,
        reason: trimmedReason,
        repo_path: repoPath,
        resume: true,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      void queryClient.invalidateQueries({ queryKey: queryKeys.approvals.all });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs.lists() });
      if (typeof data.run_id === 'string' && data.run_id) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.runs.detail(data.run_id) });
      }
    }
    const detailError = typeof data.detail === 'string'
      ? data.detail
      : Array.isArray(data.detail) && typeof data.detail[0]?.msg === 'string'
        ? data.detail[0].msg
        : typeof data.error === 'string'
          ? data.error
          : undefined;
    return {
      ok: res.ok,
      status: data.status || (res.status === 401 ? 'unauthorized' : res.status === 403 ? 'forbidden' : 'error'),
      terminalStatus: data.terminal_status,
      resumeMode: data.resume_mode,
      workflowDispatch: data.workflow_dispatch ?? null,
      error: detailError,
    };
  } catch (err) {
    console.warn('Approval decision request failed', err);
    return { ok: false, status: 'error' };
  }
}

export async function submitBatchPlanApproval(
  planIds: string[],
  approved: boolean,
  reviewer: string = 'security-lead@corp.internal',
  reason: string = '',
  reviewerGroup: string = 'security',
  repoPath?: string,
  runId?: string | null,
  apiToken?: string,
): Promise<{
  ok: boolean;
  status: string;
  count?: number;
  terminalStatus?: string;
  resumeMode?: string;
  workflowDispatch?: WorkflowDispatchInfo | null;
  error?: string;
}> {
  const trimmedReason = reason.trim();
  if (!trimmedReason) {
    return { ok: false, status: 'validation_error', error: 'Approval or rejection message is required.' };
  }
  try {
    const res = await fetch(`${API_BASE}/api/approvals/batch`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(apiToken ? { Authorization: `Bearer ${apiToken}` } : {}),
      },
      body: JSON.stringify({
        plan_ids: planIds,
        approved,
        reviewer,
        reviewer_group: reviewerGroup,
        reason: trimmedReason,
        repo_path: repoPath || '.',
        run_id: runId || undefined,
        resume: true,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      void queryClient.invalidateQueries({ queryKey: queryKeys.approvals.all });
      void queryClient.invalidateQueries({ queryKey: queryKeys.runs.lists() });
      if (typeof data.run_id === 'string' && data.run_id) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.runs.detail(data.run_id) });
      }
    }
    const detailError = typeof data.detail === 'string'
      ? data.detail
      : Array.isArray(data.detail) && typeof data.detail[0]?.msg === 'string'
        ? data.detail[0].msg
        : typeof data.error === 'string'
          ? data.error
          : undefined;
    const decisions = Array.isArray(data.decisions) ? data.decisions : [];
    const aggregateStatus = decisions.every((d: { status?: string }) => d.status === 'approved')
      ? 'approved'
      : decisions.some((d: { status?: string }) => d.status === 'rejected')
        ? 'rejected'
        : 'pending';
    return {
      ok: res.ok,
      status: res.ok ? aggregateStatus : (res.status === 401 ? 'unauthorized' : res.status === 403 ? 'forbidden' : 'error'),
      count: typeof data.count === 'number' ? data.count : planIds.length,
      terminalStatus: data.terminal_status,
      resumeMode: data.resume_mode,
      workflowDispatch: data.workflow_dispatch ?? null,
      error: detailError,
    };
  } catch (err) {
    console.warn('Batch approval decision request failed', err);
    return { ok: false, status: 'error' };
  }
}

export interface EvalArtifact {
  artifact: string;
  generated_at?: string;
  total_scenarios?: number;
  passed_scenarios?: number;
  failed_scenarios?: number;
  pass_rate?: number;
  metrics?: {
    auto_fix_rate: number | null;
    dedupe_ratio: number | null;
    avg_time_to_verified_seconds: number | null;
    policy_violations: number;
    bad_fix_rate: number | null;
    cost_per_finding_usd: number | null;
  };
  scenarios?: Array<{
    id: string;
    name: string;
    ecosystem: string;
    mode: string;
    passed: boolean;
    duration_seconds: number;
    terminal_status: string;
    exit_code: number;
    details: string;
  }>;
}

export interface RoiAssumptions {
  engineer_hourly_rate_usd: number;
  hours_per_verified_fix: number;
  hours_per_deduped_triage: number;
  hours_per_policy_block: number;
}

export interface ProviderModelSpend {
  provider: string;
  model: string;
  calls: number;
  cached_calls: number;
  prompt_tokens?: number;
  completion_tokens?: number;
  total_tokens: number;
  cost_usd: number;
}

export interface MetricsData {
  generated_at: string;
  source: string;
  data_health?: {
    run_source: string;
    supabase_status: string;
    error: string | null;
  };
  window: { run_count: number; oldest_created_at: number | null; newest_created_at: number | null };
  kpis: {
    autonomous_fix_rate: number | null;
    deduplication_ratio: number | null;
    avg_time_to_verified_seconds: number | null;
    verification_pass_rate: number | null;
    bad_fix_rate: number | null;
    policy_violations: number;
    cost_per_finding_usd: number | null;
  };
  totals: {
    findings: number;
    deduped_findings: number;
    plans: number;
    attempted_fixes: number;
    verified_fixes: number;
    attempted_auto_fixes: number;
    verified_auto_fixes: number;
  };
  resolution_distribution: { auto: number; review: number; blocked: number; self_corrected: number };
  spend?: {
    cost_recorded: boolean;
    total_llm_cost_usd: number;
    pipeline_llm_cost_usd: number;
    interactive_spend_usd: number;
    total_tokens: number;
    prompt_tokens: number;
    completion_tokens: number;
    llm_calls: number;
    cached_calls: number;
    avg_cost_per_run_usd: number | null;
    avg_cost_per_verified_fix_usd: number | null;
    by_provider_model: ProviderModelSpend[];
  };
  roi?: {
    assumptions: RoiAssumptions;
    work_avoided: {
      verified_fixes: number;
      deduped_findings_saved: number;
      policy_blocks: number;
      auto_plans_triaged: number;
    };
    estimated_hours_saved: number;
    estimated_gross_savings_usd: number;
    estimated_net_savings_usd: number;
    roi_multiple: number | null;
  };
  backlog?: {
    pending_approvals_count: number;
    oldest_pending_age_days: number | null;
    top_pending_packages: Array<{ package: string; count: number; repos: string[] }>;
    top_pending_repos: Array<{ repo: string; count: number }>;
  };
  repositories?: Array<{
    repo: string;
    runs: number;
    findings: number;
    plans: number;
    verified_fixes: number;
    pending_approvals: number;
    blocked: number;
  }>;
  top_packages?: Array<{
    package: string;
    plans: number;
    auto: number;
    review: number;
    blocked: number;
  }>;
  ecosystems: Array<{ name: string; runs: number; plans: number; percentage: number }>;
  recent_runs: Array<{
    run_id: string;
    repo_path?: string;
    terminal_status: string;
    created_at: number | string | null;
    trace_url: string | null;
  }>;
  evaluation: EvalArtifact | null;
}

export interface ExecutiveBriefResponse {
  status: 'ok' | 'unavailable' | 'error';
  cached?: boolean;
  generated_at?: string;
  provider?: string;
  model?: string;
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    cost_usd: number;
  };
  brief?: {
    headline: string;
    cost_and_roi_takeaway: string;
    top_risks: string[];
    recommended_actions: string[];
    approval_priority_note: string;
  };
  error?: string;
}

export interface ExecutiveCopilotResponse {
  status: 'ok' | 'unavailable' | 'blocked' | 'error';
  answer?: string;
  provider?: string;
  model?: string;
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    cost_usd: number;
  };
  generated_at?: string;
  error?: string;
}

export async function fetchMetrics(limit: number = 500, signal?: AbortSignal): Promise<MetricsData> {
  const res = await fetch(`${API_BASE}/api/metrics?limit=${limit}`, { signal });
  if (!res.ok) throw new Error(`Metrics request failed (${res.status})`);
  return res.json();
}

export async function fetchExecutiveBrief(
  options: { forceRefresh?: boolean; assumptions?: RoiAssumptions; limit?: number } = {},
): Promise<ExecutiveBriefResponse> {
  const res = await fetch(`${API_BASE}/api/metrics/executive-brief`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      limit: options.limit ?? 500,
      force_refresh: Boolean(options.forceRefresh),
      assumptions: options.assumptions,
    }),
  });
  if (!res.ok) {
    const detail = res.status === 405
      ? 'HTTP 405 Method Not Allowed — restart the VulnFlow backend server to load the new executive-brief route.'
      : `Executive brief request failed (HTTP ${res.status})`;
    throw new Error(detail);
  }
  return res.json();
}

export async function askExecutiveCopilot(
  question: string,
  assumptions?: RoiAssumptions,
  limit: number = 500,
): Promise<ExecutiveCopilotResponse> {
  const res = await fetch(`${API_BASE}/api/metrics/ask`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ question, assumptions, limit }),
  });
  if (!res.ok) {
    const detail = res.status === 405
      ? 'HTTP 405 Method Not Allowed — restart the VulnFlow backend server to load the new copilot route.'
      : `Executive copilot request failed (HTTP ${res.status})`;
    throw new Error(detail);
  }
  return res.json();
}

export interface WorkspaceCopilotResponse {
  status: 'ok' | 'unavailable' | 'blocked' | 'error';
  answer?: string;
  scope?: string;
  run_id?: string | null;
  citations?: string[];
  provider?: string;
  model?: string;
  usage?: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    cost_usd: number;
  };
  generated_at?: string;
  error?: string;
}

export async function askWorkspaceCopilot(
  question: string,
  options: { runId?: string | null; planId?: string | null } = {},
): Promise<WorkspaceCopilotResponse> {
  const res = await fetch(`${API_BASE}/api/copilot/ask`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      question,
      run_id: options.runId || undefined,
      plan_id: options.planId || undefined,
    }),
  });
  if (!res.ok) {
    const detail = res.status === 404 || res.status === 405
      ? `HTTP ${res.status} — restart the VulnFlow backend server to load /api/copilot/ask.`
      : `Copilot request failed (HTTP ${res.status})`;
    throw new Error(detail);
  }
  return res.json() as Promise<WorkspaceCopilotResponse>;
}

export interface DependencyFinding {
  id?: string;
  type?: string;
  package?: string;
  location?: { dependency_path?: string[] };
}

export interface RunDependencyEvidence {
  findings?: DependencyFinding[];
  deduped_findings?: DependencyFinding[];
  root_cause_groups?: Array<{
    root_cause_id: string;
    root_cause_package: string;
    dependency_chain?: string[];
    findings?: DependencyFinding[];
  }>;
  plans?: Array<{ id: string; root_cause_id: string }>;
  audit_events?: Array<{
    event_type: string;
    payload?: { plan_id?: string; affected_services?: number; affected_repositories?: number };
  }>;
}

export async function fetchRunDependencyEvidence(
  runId: string,
  signal?: AbortSignal,
): Promise<RunDependencyEvidence> {
  const res = await fetch(`${API_BASE}/api/runs/${encodeURIComponent(runId)}/dependencies`, { signal });
  if (!res.ok) throw new Error(`Run dependency request failed (${res.status})`);
  return res.json() as Promise<RunDependencyEvidence>;
}
