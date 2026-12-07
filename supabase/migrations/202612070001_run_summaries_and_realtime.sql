-- supabase/migrations/202612070001_run_summaries_and_realtime.sql
-- Non-destructive migration adding dedicated run summary columns, on-demand section RPCs,
-- lightweight approval summary views, and lightweight Supabase Realtime event notifications.

alter table public.vulnflow_runs
    add column if not exists branch text,
    add column if not exists execution_mode text not null default 'pr',
    add column if not exists ecosystem text,
    add column if not exists exit_code integer,
    add column if not exists findings_count integer not null default 0,
    add column if not exists deduped_findings_count integer not null default 0,
    add column if not exists root_cause_count integer not null default 0,
    add column if not exists plans_count integer not null default 0,
    add column if not exists approved_count integer not null default 0,
    add column if not exists pending_approval_count integer not null default 0,
    add column if not exists fixes_applied integer not null default 0,
    add column if not exists prs_count integer not null default 0,
    add column if not exists prs_summary jsonb not null default '[]'::jsonb,
    add column if not exists severity_summary jsonb not null default '{}'::jsonb,
    add column if not exists blocking_reason text,
    add column if not exists reconcile_outcome text,
    add column if not exists plan_lifecycles jsonb not null default '{}'::jsonb,
    add column if not exists has_report boolean not null default false;

create index if not exists vulnflow_runs_repo_updated_idx
    on public.vulnflow_runs(repository_id, updated_at desc, created_at desc);

create index if not exists vulnflow_runs_status_idx
    on public.vulnflow_runs(status);

create or replace function public._vulnflow_extract_run_summary(
    p_state jsonb,
    p_status text default 'unknown'
) returns jsonb
language plpgsql
immutable
as $$
declare
    v_state jsonb := coalesce(p_state, '{}'::jsonb);
    v_status text := coalesce(nullif(v_state ->> 'terminal_status', ''), nullif(p_status, ''), 'unknown');
    v_findings jsonb := case when jsonb_typeof(v_state -> 'findings') = 'array' then v_state -> 'findings' else '[]'::jsonb end;
    v_deduped jsonb := case when jsonb_typeof(v_state -> 'deduped_findings') = 'array' then v_state -> 'deduped_findings' else '[]'::jsonb end;
    v_root_causes jsonb := case when jsonb_typeof(v_state -> 'root_cause_groups') = 'array' then v_state -> 'root_cause_groups' else '[]'::jsonb end;
    v_plans jsonb := case when jsonb_typeof(v_state -> 'plans') = 'array' then v_state -> 'plans' else '[]'::jsonb end;
    v_approved jsonb := case when jsonb_typeof(v_state -> 'approved_plans') = 'array' then v_state -> 'approved_plans' else '[]'::jsonb end;
    v_pending jsonb := case when jsonb_typeof(v_state -> 'pending_approval_plans') = 'array' then v_state -> 'pending_approval_plans' else '[]'::jsonb end;
    v_patches jsonb := case when jsonb_typeof(v_state -> 'patches') = 'array' then v_state -> 'patches' else '[]'::jsonb end;
    v_prs jsonb := case when jsonb_typeof(v_state -> 'pull_requests') = 'array' then v_state -> 'pull_requests' else '[]'::jsonb end;
    v_branches jsonb := case when jsonb_typeof(v_state -> 'created_branches') = 'array' then v_state -> 'created_branches' else '[]'::jsonb end;
    v_severity_source jsonb;
    v_severity_summary jsonb;
    v_prs_summary jsonb;
    v_plan_lifecycles jsonb;
    v_exit_code integer;
    v_branch text;
    v_findings_count integer;
begin
    v_findings_count := greatest(
        jsonb_array_length(v_findings),
        coalesce((v_state ->> 'findings_count')::integer, 0)
    );

    if v_status in ('queued', 'running') then
        v_exit_code := null;
    elsif (v_state ->> 'exit_code') ~ '^-?\d+$' then
        v_exit_code := (v_state ->> 'exit_code')::integer;
    elsif v_status = 'pending_approval' then
        v_exit_code := 10;
    elsif v_status in ('blocked', 'blocked_policy') then
        v_exit_code := 20;
    elsif v_status = 'failed_verification' then
        v_exit_code := 30;
    elsif v_status in ('error', 'failed') then
        v_exit_code := 1;
    else
        v_exit_code := 0;
    end if;

    v_branch := coalesce(
        nullif(v_prs -> 0 ->> 'branch', ''),
        nullif(v_branches ->> 0, ''),
        nullif(v_state ->> 'branch', '')
    );

    v_severity_source := case when jsonb_array_length(v_findings) > 0 then v_findings else v_deduped end;
    select coalesce(jsonb_object_agg(sev, cnt), '{}'::jsonb)
      into v_severity_summary
      from (
          select lower(coalesce(nullif(item ->> 'severity', ''), 'unknown')) as sev, count(*)::integer as cnt
            from jsonb_array_elements(v_severity_source) as item
           group by 1
      ) s;

    select coalesce(
        jsonb_agg(
            jsonb_strip_nulls(
                jsonb_build_object(
                    'title', pr ->> 'title',
                    'branch', pr ->> 'branch',
                    'pr_url', pr ->> 'pr_url',
                    'status', pr ->> 'status'
                )
            )
        ),
        '[]'::jsonb
    )
      into v_prs_summary
      from jsonb_array_elements(v_prs) as pr;

    select coalesce(
        jsonb_object_agg(
            p ->> 'id',
            coalesce(nullif(p ->> 'lifecycle_status', ''), 'proposed')
        ),
        '{}'::jsonb
    )
      into v_plan_lifecycles
      from jsonb_array_elements(v_plans) as p
     where nullif(p ->> 'id', '') is not null;

    return jsonb_build_object(
        'terminal_status', v_status,
        'branch', v_branch,
        'execution_mode', coalesce(nullif(v_state ->> 'mode', ''), 'pr'),
        'ecosystem', nullif(v_state ->> 'ecosystem', ''),
        'exit_code', v_exit_code,
        'findings_count', v_findings_count,
        'deduped_findings_count', greatest(jsonb_array_length(v_deduped), coalesce((v_state ->> 'deduped_findings_count')::integer, 0)),
        'root_cause_count', jsonb_array_length(v_root_causes),
        'plans_count', jsonb_array_length(v_plans),
        'approved_count', jsonb_array_length(v_approved),
        'pending_approval_count', jsonb_array_length(v_pending),
        'fixes_applied', jsonb_array_length(v_patches),
        'prs_count', jsonb_array_length(v_prs),
        'prs_summary', v_prs_summary,
        'severity_summary', v_severity_summary,
        'blocking_reason', nullif(v_state ->> 'blocking_reason', ''),
        'reconcile_outcome', nullif(v_state ->> 'reconcile_outcome', ''),
        'plan_lifecycles', v_plan_lifecycles,
        'has_report', (v_status not in ('queued', 'running'))
    );
end;
$$;

-- Non-destructive backfill for all historical runs
update public.vulnflow_runs r
   set status = coalesce(nullif(sub.s ->> 'terminal_status', ''), r.status),
       branch = sub.s ->> 'branch',
       execution_mode = coalesce(nullif(sub.s ->> 'execution_mode', ''), 'pr'),
       ecosystem = sub.s ->> 'ecosystem',
       exit_code = case when sub.s ? 'exit_code' and (sub.s ->> 'exit_code') is not null then (sub.s ->> 'exit_code')::integer else r.exit_code end,
       findings_count = coalesce((sub.s ->> 'findings_count')::integer, 0),
       deduped_findings_count = coalesce((sub.s ->> 'deduped_findings_count')::integer, 0),
       root_cause_count = coalesce((sub.s ->> 'root_cause_count')::integer, 0),
       plans_count = coalesce((sub.s ->> 'plans_count')::integer, 0),
       approved_count = coalesce((sub.s ->> 'approved_count')::integer, 0),
       pending_approval_count = coalesce((sub.s ->> 'pending_approval_count')::integer, 0),
       fixes_applied = coalesce((sub.s ->> 'fixes_applied')::integer, 0),
       prs_count = coalesce((sub.s ->> 'prs_count')::integer, 0),
       prs_summary = coalesce(sub.s -> 'prs_summary', '[]'::jsonb),
       severity_summary = coalesce(sub.s -> 'severity_summary', '{}'::jsonb),
       blocking_reason = sub.s ->> 'blocking_reason',
       reconcile_outcome = sub.s ->> 'reconcile_outcome',
       plan_lifecycles = coalesce(sub.s -> 'plan_lifecycles', '{}'::jsonb),
       has_report = coalesce((sub.s ->> 'has_report')::boolean, false)
  from (
      select cp.run_id,
             public._vulnflow_extract_run_summary(cp.state, cp.status) as s
        from public.vulnflow_workflow_checkpoints cp
  ) sub
 where sub.run_id = r.id;

-- Backfill runs that only have plan occurrences (no checkpoint yet)
update public.vulnflow_runs r
   set plans_count = occ.plans_count,
       pending_approval_count = case when r.status = 'pending_approval' then occ.plans_count else 0 end,
       plan_lifecycles = occ.plan_lifecycles,
       exit_code = case when r.status = 'pending_approval' then 10 else r.exit_code end,
       has_report = (r.status not in ('queued', 'running'))
  from (
      select po.run_id,
             count(*)::integer as plans_count,
             coalesce(jsonb_object_agg(po.external_plan_id, coalesce(po.lifecycle_status, 'proposed')), '{}'::jsonb) as plan_lifecycles
        from public.vulnflow_plan_occurrences po
       group by po.run_id
  ) occ
 where occ.run_id = r.id
   and not exists (select 1 from public.vulnflow_workflow_checkpoints cp where cp.run_id = r.id);

-- Update vulnflow_save_checkpoint to maintain summary columns atomically
create or replace function public.vulnflow_save_checkpoint(
    p_organization_slug text,
    p_repository_key text,
    p_run_id text,
    p_status text,
    p_current_node text,
    p_state jsonb
) returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_org_id uuid;
    v_repo_id uuid;
    v_run_uuid uuid;
    v_summary jsonb;
    v_effective_status text;
begin
    insert into public.vulnflow_organizations(slug, display_name)
    values (lower(trim(p_organization_slug)), trim(p_organization_slug))
    on conflict (slug) do update set display_name = coalesce(public.vulnflow_organizations.display_name, excluded.display_name)
    returning id into v_org_id;

    insert into public.vulnflow_repositories(organization_id, repository_key, display_name)
    values (v_org_id, lower(trim(p_repository_key)), trim(p_repository_key))
    on conflict (organization_id, repository_key) do update
        set display_name = coalesce(public.vulnflow_repositories.display_name, excluded.display_name)
    returning id into v_repo_id;

    v_summary := public._vulnflow_extract_run_summary(p_state, p_status);
    v_effective_status := coalesce(nullif(p_status, ''), v_summary ->> 'terminal_status', 'running');

    insert into public.vulnflow_runs(
        repository_id,
        external_run_id,
        status,
        branch,
        execution_mode,
        ecosystem,
        exit_code,
        findings_count,
        deduped_findings_count,
        root_cause_count,
        plans_count,
        approved_count,
        pending_approval_count,
        fixes_applied,
        prs_count,
        prs_summary,
        severity_summary,
        blocking_reason,
        reconcile_outcome,
        plan_lifecycles,
        has_report
    )
    values (
        v_repo_id,
        p_run_id,
        v_effective_status,
        v_summary ->> 'branch',
        coalesce(nullif(v_summary ->> 'execution_mode', ''), 'pr'),
        v_summary ->> 'ecosystem',
        (v_summary ->> 'exit_code')::integer,
        coalesce((v_summary ->> 'findings_count')::integer, 0),
        coalesce((v_summary ->> 'deduped_findings_count')::integer, 0),
        coalesce((v_summary ->> 'root_cause_count')::integer, 0),
        coalesce((v_summary ->> 'plans_count')::integer, 0),
        coalesce((v_summary ->> 'approved_count')::integer, 0),
        coalesce((v_summary ->> 'pending_approval_count')::integer, 0),
        coalesce((v_summary ->> 'fixes_applied')::integer, 0),
        coalesce((v_summary ->> 'prs_count')::integer, 0),
        coalesce(v_summary -> 'prs_summary', '[]'::jsonb),
        coalesce(v_summary -> 'severity_summary', '{}'::jsonb),
        v_summary ->> 'blocking_reason',
        v_summary ->> 'reconcile_outcome',
        coalesce(v_summary -> 'plan_lifecycles', '{}'::jsonb),
        coalesce((v_summary ->> 'has_report')::boolean, false)
    )
    on conflict (repository_id, external_run_id) do update set
        status = excluded.status,
        branch = excluded.branch,
        execution_mode = excluded.execution_mode,
        ecosystem = excluded.ecosystem,
        exit_code = excluded.exit_code,
        findings_count = excluded.findings_count,
        deduped_findings_count = excluded.deduped_findings_count,
        root_cause_count = excluded.root_cause_count,
        plans_count = excluded.plans_count,
        approved_count = excluded.approved_count,
        pending_approval_count = excluded.pending_approval_count,
        fixes_applied = excluded.fixes_applied,
        prs_count = excluded.prs_count,
        prs_summary = excluded.prs_summary,
        severity_summary = excluded.severity_summary,
        blocking_reason = excluded.blocking_reason,
        reconcile_outcome = excluded.reconcile_outcome,
        plan_lifecycles = excluded.plan_lifecycles,
        has_report = excluded.has_report,
        updated_at = now()
    returning id into v_run_uuid;

    insert into public.vulnflow_workflow_checkpoints(run_id, current_node, status, state)
    values (v_run_uuid, p_current_node, v_effective_status, p_state)
    on conflict (run_id) do update set
        current_node = excluded.current_node,
        status = excluded.status,
        state = excluded.state,
        updated_at = now();
end;
$$;

-- Lightweight run summary view
create or replace view public.vulnflow_run_summaries
with (security_invoker = true)
as
select
    o.slug as organization_slug,
    repos.repository_key,
    r.id as run_uuid,
    r.external_run_id as run_id,
    r.status as terminal_status,
    r.branch,
    r.execution_mode as mode,
    r.ecosystem,
    r.exit_code,
    r.findings_count,
    r.deduped_findings_count,
    r.root_cause_count,
    r.plans_count,
    r.approved_count,
    r.pending_approval_count as pending_count,
    r.fixes_applied,
    r.prs_count,
    r.prs_summary as prs,
    r.severity_summary,
    r.blocking_reason,
    r.reconcile_outcome,
    r.plan_lifecycles,
    r.has_report,
    r.created_at,
    r.updated_at
from public.vulnflow_runs r
join public.vulnflow_repositories repos on repos.id = r.repository_id
join public.vulnflow_organizations o on o.id = repos.organization_id;

-- Lightweight approval summary view (omits diff, rationale, policy_reason for <1KB responses)
create or replace view public.vulnflow_pending_approval_summaries
with (security_invoker = true)
as
select
    o.slug as organization_slug,
    repos.repository_key,
    ar.id as approval_request_id,
    ar.approval_key,
    po.external_plan_id as plan_id,
    po.plan_snapshot ->> 'target_package' as target_package,
    po.plan_snapshot ->> 'root_cause_id' as root_cause_id,
    po.plan_snapshot ->> 'target_version' as target_version,
    coalesce(
        nullif(po.plan_snapshot ->> 'installed_version', ''),
        nullif(po.plan_snapshot #>> '{evidence,0,current_version}', ''),
        nullif(po.plan_snapshot #>> '{evidence,0,installed_version}', '')
    ) as current_version,
    po.plan_snapshot ->> 'action' as action,
    po.plan_snapshot ->> 'risk_tier' as risk_tier,
    coalesce(nullif(po.plan_snapshot ->> 'ecosystem', ''), runs.ecosystem) as ecosystem,
    coalesce(req.required_groups, array[]::text[]) as required_groups,
    coalesce(sat.satisfied_groups, array[]::text[]) as satisfied_groups,
    runs.external_run_id as run_id,
    ar.created_at
from public.vulnflow_approval_requests ar
join public.vulnflow_repositories repos on repos.id = ar.repository_id
join public.vulnflow_organizations o on o.id = repos.organization_id
join lateral (
    select occurrence.external_plan_id, occurrence.plan_snapshot, occurrence.run_id
      from public.vulnflow_plan_approval_links link
      join public.vulnflow_plan_occurrences occurrence on occurrence.id = link.plan_occurrence_id
     where link.approval_request_id = ar.id
     order by occurrence.created_at desc
     limit 1
) po on true
left join public.vulnflow_runs runs on runs.id = po.run_id
left join lateral (
    select array_agg(approver_group order by step_order) as required_groups
      from public.vulnflow_approval_requirements
     where approval_request_id = ar.id
) req on true
left join lateral (
    with latest as (
        select distinct on (reviewer, reviewer_group) reviewer_group, approved
          from public.vulnflow_approval_decisions
         where approval_request_id = ar.id
         order by reviewer, reviewer_group, created_at desc
    )
    select array_agg(distinct reviewer_group) filter (where approved) as satisfied_groups from latest
) sat on true
where ar.status = 'pending';

-- Single integer count of pending_approval runs (avoids scanning checkpoints)
create or replace function public.vulnflow_count_pending_runs(
    p_organization_slug text,
    p_repository_key text default null
) returns integer
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select count(*)::integer
      from public.vulnflow_runs r
      join public.vulnflow_repositories repos on repos.id = r.repository_id
      join public.vulnflow_organizations o on o.id = repos.organization_id
     where o.slug = lower(trim(p_organization_slug))
       and (p_repository_key is null or repos.repository_key = lower(trim(p_repository_key)))
       and r.status = 'pending_approval';
$$;

-- On-demand approval detail RPC (returns diff, rationale, policy_reason, decisions for one plan)
create or replace function public.vulnflow_get_approval_detail(
    p_organization_slug text,
    p_plan_id text,
    p_repository_key text default null
) returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select coalesce((
        select jsonb_build_object(
            'id', po.external_plan_id,
            'approvalRequestId', ar.id,
            'repo', repos.repository_key,
            'runId', runs.external_run_id,
            'targetPackage', coalesce(po.plan_snapshot ->> 'target_package', po.plan_snapshot ->> 'root_cause_id', 'unknown'),
            'currentVersion', coalesce(
                nullif(po.plan_snapshot ->> 'installed_version', ''),
                nullif(po.plan_snapshot #>> '{evidence,0,current_version}', ''),
                (
                    select f ->> 'version'
                      from public.vulnflow_workflow_checkpoints cp,
                           lateral jsonb_array_elements(coalesce(cp.state -> 'findings', '[]'::jsonb)) as f
                     where cp.run_id = po.run_id
                       and f ->> 'id' = any(
                           array(select jsonb_array_elements_text(coalesce(po.plan_snapshot -> 'finding_ids', '[]'::jsonb)))
                       )
                       and nullif(f ->> 'version', '') is not null
                     limit 1
                ),
                'unknown'
            ),
            'proposedVersion', coalesce(nullif(po.plan_snapshot ->> 'target_version', ''), 'N/A'),
            'action', upper(coalesce(nullif(po.plan_snapshot ->> 'action', ''), 'BUMP')),
            'riskTier', upper(coalesce(nullif(po.plan_snapshot ->> 'risk_tier', ''), 'REVIEW')),
            'ecosystem', coalesce(nullif(po.plan_snapshot ->> 'ecosystem', ''), runs.ecosystem),
            'reason', coalesce(nullif(po.plan_snapshot #>> '{policy_result,reason}', ''), 'Requires human security review.'),
            'rationale', coalesce(po.plan_snapshot ->> 'rationale', ''),
            'diff', coalesce(
                (
                    select p ->> 'diff'
                      from public.vulnflow_workflow_checkpoints cp,
                           lateral jsonb_array_elements(coalesce(cp.state -> 'patches', '[]'::jsonb)) as p
                     where cp.run_id = po.run_id
                       and p ->> 'plan_id' = po.external_plan_id
                       and nullif(p ->> 'diff', '') is not null
                     limit 1
                ),
                po.plan_snapshot #>> '{evidence,0,diff}',
                ''
            ),
            'status', ar.status,
            'requiredGroups', coalesce((
                select jsonb_agg(approver_group order by step_order)
                  from public.vulnflow_approval_requirements
                 where approval_request_id = ar.id
            ), '[]'::jsonb),
            'satisfiedGroups', coalesce((
                with latest as (
                    select distinct on (reviewer, reviewer_group) reviewer_group, approved
                      from public.vulnflow_approval_decisions
                     where approval_request_id = ar.id
                     order by reviewer, reviewer_group, created_at desc
                )
                select jsonb_agg(distinct reviewer_group) filter (where approved) from latest
            ), '[]'::jsonb),
            'decisions', coalesce((
                select jsonb_agg(
                    jsonb_build_object(
                        'reviewer', d.reviewer,
                        'reviewerGroup', d.reviewer_group,
                        'approved', d.approved,
                        'reason', d.reason,
                        'createdAt', d.created_at
                    ) order by d.created_at desc
                )
                  from public.vulnflow_approval_decisions d
                 where d.approval_request_id = ar.id
            ), '[]'::jsonb),
            'createdAt', ar.created_at
        )
        from public.vulnflow_organizations o
        join public.vulnflow_repositories repos on repos.organization_id = o.id
        join public.vulnflow_plan_occurrences po on po.repository_id = repos.id
        join public.vulnflow_runs runs on runs.id = po.run_id
        left join public.vulnflow_plan_approval_links pal on pal.plan_occurrence_id = po.id
        left join public.vulnflow_approval_requests ar on ar.id = pal.approval_request_id
       where o.slug = lower(trim(p_organization_slug))
         and (p_repository_key is null or repos.repository_key = lower(trim(p_repository_key)))
         and po.external_plan_id = p_plan_id
       order by ar.created_at desc nulls last, po.created_at desc
       limit 1
    ), '{}'::jsonb);
$$;

-- On-demand paginated run section RPC (extracts only the requested slice from state JSONB)
create or replace function public.vulnflow_get_run_section(
    p_organization_slug text,
    p_run_id text,
    p_section text,
    p_offset integer default 0,
    p_limit integer default 10,
    p_severity text default null
) returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
    v_run public.vulnflow_runs%rowtype;
    v_repo_key text;
    v_cp public.vulnflow_workflow_checkpoints%rowtype;
    v_state jsonb := '{}'::jsonb;
    v_off integer := greatest(0, coalesce(p_offset, 0));
    v_lim integer := least(greatest(1, coalesce(p_limit, 10)), 200);
    v_items jsonb := '[]'::jsonb;
    v_total integer := 0;
begin
    select r.id, r.repository_id, r.external_run_id, r.status, r.created_at, r.updated_at,
           r.branch, r.execution_mode, r.ecosystem, r.exit_code, r.findings_count,
           r.deduped_findings_count, r.root_cause_count, r.plans_count, r.approved_count,
           r.pending_approval_count, r.fixes_applied, r.prs_count, r.prs_summary,
           r.severity_summary, r.blocking_reason, r.reconcile_outcome, r.plan_lifecycles,
           r.has_report, repos.repository_key
      into v_run.id, v_run.repository_id, v_run.external_run_id, v_run.status, v_run.created_at, v_run.updated_at,
           v_run.branch, v_run.execution_mode, v_run.ecosystem, v_run.exit_code, v_run.findings_count,
           v_run.deduped_findings_count, v_run.root_cause_count, v_run.plans_count, v_run.approved_count,
           v_run.pending_approval_count, v_run.fixes_applied, v_run.prs_count, v_run.prs_summary,
           v_run.severity_summary, v_run.blocking_reason, v_run.reconcile_outcome, v_run.plan_lifecycles,
           v_run.has_report, v_repo_key
      from public.vulnflow_runs r
      join public.vulnflow_repositories repos on repos.id = r.repository_id
      join public.vulnflow_organizations o on o.id = repos.organization_id
     where o.slug = lower(trim(p_organization_slug))
       and r.external_run_id = p_run_id
     order by r.updated_at desc
     limit 1;

    if v_run.id is null then
        return null;
    end if;

    select * into v_cp
      from public.vulnflow_workflow_checkpoints
     where run_id = v_run.id
     limit 1;

    v_state := coalesce(v_cp.state, '{}'::jsonb);

    if p_section = 'overview' then
        return jsonb_build_object(
            'run_id', v_run.external_run_id,
            'repo_path', v_repo_key,
            'terminal_status', v_run.status,
            'current_node', v_cp.current_node,
            'branch', v_run.branch,
            'mode', v_run.execution_mode,
            'scanner', coalesce(nullif(v_state ->> 'scanner', ''), 'trivy'),
            'ecosystem', coalesce(v_run.ecosystem, nullif(v_state ->> 'ecosystem', '')),
            'exit_code', v_run.exit_code,
            'findings_count', v_run.findings_count,
            'deduped_findings_count', v_run.deduped_findings_count,
            'root_cause_count', v_run.root_cause_count,
            'plans_count', v_run.plans_count,
            'approved_count', v_run.approved_count,
            'pending_count', v_run.pending_approval_count,
            'fixes_applied', v_run.fixes_applied,
            'prs_count', v_run.prs_count,
            'prs', v_run.prs_summary,
            'severity_summary', v_run.severity_summary,
            'blocking_reason', coalesce(v_run.blocking_reason, v_state ->> 'blocking_reason'),
            'error', v_state ->> 'error',
            'exception_ticket', v_state -> 'exception_ticket',
            'reconcile_outcome', coalesce(v_run.reconcile_outcome, v_state ->> 'reconcile_outcome'),
            'reconcile_outcomes', coalesce(v_state -> 'reconcile_outcomes', '{}'::jsonb),
            'plan_lifecycles', v_run.plan_lifecycles,
            'has_report', v_run.has_report,
            'created_at', v_run.created_at,
            'updated_at', v_run.updated_at
        );
    elsif p_section = 'findings' then
        with filtered as (
            select (f - 'raw_ref' - 'metadata') as item, ord
              from jsonb_array_elements(coalesce(v_state -> 'findings', '[]'::jsonb)) with ordinality as t(f, ord)
             where p_severity is null or lower(coalesce(f ->> 'severity', '')) = lower(p_severity)
        )
        select coalesce((select count(*)::integer from filtered), 0),
               coalesce((select jsonb_agg(item order by ord) from (select item, ord from filtered order by ord offset v_off limit v_lim) p), '[]'::jsonb)
          into v_total, v_items;
        return jsonb_build_object('run_id', v_run.external_run_id, 'items', v_items, 'total', v_total, 'offset', v_off, 'limit', v_lim);
    elsif p_section = 'plans' then
        with all_plans as (
            select p as item, ord
              from jsonb_array_elements(coalesce(v_state -> 'plans', '[]'::jsonb)) with ordinality as t(p, ord)
        )
        select coalesce((select count(*)::integer from all_plans), 0),
               coalesce((select jsonb_agg(item order by ord) from (select item, ord from all_plans order by ord offset v_off limit v_lim) p), '[]'::jsonb)
          into v_total, v_items;
        return jsonb_build_object('run_id', v_run.external_run_id, 'items', v_items, 'total', v_total, 'offset', v_off, 'limit', v_lim);
    elsif p_section = 'logs' then
        with all_patches as (
            select p as item, ord
              from jsonb_array_elements(coalesce(v_state -> 'patches', '[]'::jsonb)) with ordinality as t(p, ord)
        )
        select coalesce((select count(*)::integer from all_patches), 0),
               coalesce((select jsonb_agg(item order by ord) from (select item, ord from all_patches order by ord offset v_off limit v_lim) p), '[]'::jsonb)
          into v_total, v_items;
        return jsonb_build_object(
            'run_id', v_run.external_run_id,
            'patches', v_items,
            'test_results', coalesce(v_state -> 'test_results', '[]'::jsonb),
            'created_branches', coalesce(v_state -> 'created_branches', '[]'::jsonb),
            'total', v_total,
            'offset', v_off,
            'limit', v_lim
        );
    elsif p_section = 'verification' then
        with all_ver as (
            select v as item, ord
              from jsonb_array_elements(coalesce(v_state -> 'verification_results', '[]'::jsonb)) with ordinality as t(v, ord)
        )
        select coalesce((select count(*)::integer from all_ver), 0),
               coalesce((select jsonb_agg(item order by ord) from (select item, ord from all_ver order by ord offset v_off limit v_lim) p), '[]'::jsonb)
          into v_total, v_items;
        return jsonb_build_object(
            'run_id', v_run.external_run_id,
            'items', v_items,
            'reconciliations', coalesce(v_state -> 'reconciliations', '[]'::jsonb),
            'total', v_total,
            'offset', v_off,
            'limit', v_lim
        );
    elsif p_section = 'audit' then
        with all_audit as (
            select a as item, ord
              from jsonb_array_elements(coalesce(v_state -> 'audit_events', '[]'::jsonb)) with ordinality as t(a, ord)
        )
        select coalesce((select count(*)::integer from all_audit), 0),
               coalesce((select jsonb_agg(item order by ord) from (select item, ord from all_audit order by ord offset v_off limit v_lim) p), '[]'::jsonb)
          into v_total, v_items;
        return jsonb_build_object('run_id', v_run.external_run_id, 'items', v_items, 'total', v_total, 'offset', v_off, 'limit', v_lim);
    elsif p_section = 'dependencies' then
        return jsonb_build_object(
            'run_id', v_run.external_run_id,
            'findings', coalesce((
                select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                    'id', f ->> 'id',
                    'type', f ->> 'type',
                    'package', f ->> 'package',
                    'location', jsonb_build_object('dependency_path', f #> '{location,dependency_path}')
                )))
                  from jsonb_array_elements(coalesce(v_state -> 'findings', '[]'::jsonb)) as f
            ), '[]'::jsonb),
            'deduped_findings', coalesce((
                select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                    'id', f ->> 'id',
                    'type', f ->> 'type',
                    'package', f ->> 'package',
                    'location', jsonb_build_object('dependency_path', f #> '{location,dependency_path}')
                )))
                  from jsonb_array_elements(coalesce(v_state -> 'deduped_findings', '[]'::jsonb)) as f
            ), '[]'::jsonb),
            'root_cause_groups', coalesce(v_state -> 'root_cause_groups', '[]'::jsonb),
            'plans', coalesce((
                select jsonb_agg(jsonb_build_object('id', p ->> 'id', 'root_cause_id', p ->> 'root_cause_id'))
                  from jsonb_array_elements(coalesce(v_state -> 'plans', '[]'::jsonb)) as p
            ), '[]'::jsonb),
            'audit_events', coalesce((
                select jsonb_agg(a)
                  from jsonb_array_elements(coalesce(v_state -> 'audit_events', '[]'::jsonb)) as a
                 where a ->> 'event_type' = 'GRAPH_RAG_CONTEXT_BUILT'
            ), '[]'::jsonb)
        );
    end if;

    return null;
end;
$$;

-- Lightweight metrics projection RPC (avoids transferring raw_findings, full findings, and patch diffs)
create or replace function public.vulnflow_get_metrics_runs(
    p_organization_slug text,
    p_limit integer default 500
) returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select coalesce(jsonb_agg(item), '[]'::jsonb)
      from (
          select jsonb_build_object(
              'run_id', r.external_run_id,
              'repo_path', repos.repository_key,
              'terminal_status', r.status,
              'created_at', extract(epoch from r.created_at) * 1000.0,
              'findings_count', r.findings_count,
              'evidence_snapshot', jsonb_build_object(
                  'repo_path', repos.repository_key,
                  'ecosystem', coalesce(r.ecosystem, cp.state ->> 'ecosystem', 'unknown'),
                  'findings_count', r.findings_count,
                  'deduped_findings_count', r.deduped_findings_count,
                  'plans', coalesce((
                      select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                          'id', p ->> 'id',
                          'target_package', p ->> 'target_package',
                          'root_cause_id', p ->> 'root_cause_id',
                          'risk_tier', p ->> 'risk_tier',
                          'policy_result', jsonb_build_object('status', p #>> '{policy_result,status}'),
                          'llm_enrichment', p -> 'llm_enrichment'
                      )))
                        from jsonb_array_elements(coalesce(cp.state -> 'plans', '[]'::jsonb)) as p
                  ), '[]'::jsonb),
                  'patches', coalesce((
                      select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                          'plan_id', pt ->> 'plan_id',
                          'branch', pt ->> 'branch'
                      )))
                        from jsonb_array_elements(coalesce(cp.state -> 'patches', '[]'::jsonb)) as pt
                  ), '[]'::jsonb),
                  'verification_results', coalesce(cp.state -> 'verification_results', '[]'::jsonb),
                  'audit_events', coalesce((
                      select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                          'timestamp', ae -> 'timestamp',
                          'event_type', ae ->> 'event_type',
                          'payload', case
                              when (ae ->> 'event_type') in ('CODE_REFACTORING_APPLIED', 'SELF_CORRECTION_TRIGGERED', 'PLAN_FORMULATED')
                              then jsonb_strip_nulls(jsonb_build_object(
                                  'plan_id', ae #>> '{payload,plan_id}',
                                  'llm_usage', ae #> '{payload,llm_usage}',
                                  'llm_enrichment', ae #> '{payload,llm_enrichment}'
                              ))
                              else null
                          end
                      )))
                        from jsonb_array_elements(coalesce(cp.state -> 'audit_events', '[]'::jsonb)) as ae
                  ), '[]'::jsonb)
              )
          ) as item
          from public.vulnflow_runs r
          join public.vulnflow_repositories repos on repos.id = r.repository_id
          join public.vulnflow_organizations o on o.id = repos.organization_id
          left join public.vulnflow_workflow_checkpoints cp on cp.run_id = r.id
         where o.slug = lower(trim(p_organization_slug))
         order by r.updated_at desc, r.created_at desc
         limit least(greatest(1, coalesce(p_limit, 500)), 5000)
      ) sub;
$$;

-- Lightweight Realtime notifications table (IDs + status only, never full state or diffs)
create table if not exists public.vulnflow_realtime_notifications (
    id bigserial primary key,
    organization_slug text not null,
    repository_key text,
    entity_type text not null check (entity_type in ('approval', 'run')),
    entity_id text not null,
    event_type text not null,
    status text,
    created_at timestamptz not null default now()
);

create index if not exists vulnflow_realtime_notifications_created_idx
    on public.vulnflow_realtime_notifications(created_at desc);

alter table public.vulnflow_realtime_notifications enable row level security;

create or replace function public._vulnflow_emit_realtime_notification()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_org_slug text;
    v_repo_key text;
    v_entity_type text;
    v_entity_id text;
    v_event_type text;
    v_status text;
begin
    if tg_table_name = 'vulnflow_approval_requests' then
        select o.slug, r.repository_key
          into v_org_slug, v_repo_key
          from public.vulnflow_repositories r
          join public.vulnflow_organizations o on o.id = r.organization_id
         where r.id = new.repository_id;

        if tg_op = 'UPDATE' and old.status is not distinct from new.status then
            return new;
        end if;

        v_entity_type := 'approval';
        v_entity_id := coalesce(new.plan_key, new.id::text);
        v_event_type := case when tg_op = 'INSERT' then 'approval_created' else 'approval_updated' end;
        v_status := new.status;
    elsif tg_table_name = 'vulnflow_runs' then
        select o.slug, r.repository_key
          into v_org_slug, v_repo_key
          from public.vulnflow_repositories r
          join public.vulnflow_organizations o on o.id = r.organization_id
         where r.id = new.repository_id;

        if tg_op = 'UPDATE' and old.status is not distinct from new.status then
            return new;
        end if;

        v_entity_type := 'run';
        v_entity_id := new.external_run_id;
        v_event_type := case when tg_op = 'INSERT' then 'run_created' else 'run_status_changed' end;
        v_status := new.status;
    else
        return new;
    end if;

    if v_org_slug is not null then
        insert into public.vulnflow_realtime_notifications(
            organization_slug, repository_key, entity_type, entity_id, event_type, status
        ) values (
            v_org_slug, v_repo_key, v_entity_type, v_entity_id, v_event_type, v_status
        );

        delete from public.vulnflow_realtime_notifications
         where created_at < now() - interval '24 hours';

        perform pg_notify(
            'vulnflow_events',
            json_build_object(
                'organization_slug', v_org_slug,
                'repository_key', v_repo_key,
                'entity_type', v_entity_type,
                'entity_id', v_entity_id,
                'event_type', v_event_type,
                'status', v_status
            )::text
        );
    end if;

    return new;
end;
$$;

drop trigger if exists vulnflow_approval_realtime_trg on public.vulnflow_approval_requests;
create trigger vulnflow_approval_realtime_trg
    after insert or update of status on public.vulnflow_approval_requests
    for each row execute function public._vulnflow_emit_realtime_notification();

drop trigger if exists vulnflow_run_realtime_trg on public.vulnflow_runs;
create trigger vulnflow_run_realtime_trg
    after insert or update of status on public.vulnflow_runs
    for each row execute function public._vulnflow_emit_realtime_notification();

do $$
begin
    if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
        if not exists (
            select 1
              from pg_publication_tables
             where pubname = 'supabase_realtime'
               and schemaname = 'public'
               and tablename = 'vulnflow_realtime_notifications'
        ) then
            alter publication supabase_realtime add table public.vulnflow_realtime_notifications;
        end if;
    end if;
end $$;

grant select on public.vulnflow_run_summaries to service_role;
grant select on public.vulnflow_pending_approval_summaries to service_role;
grant all on table public.vulnflow_realtime_notifications to service_role;
grant usage, select on sequence public.vulnflow_realtime_notifications_id_seq to service_role;

revoke all on function public.vulnflow_count_pending_runs(text, text) from public, anon, authenticated;
revoke all on function public.vulnflow_get_approval_detail(text, text, text) from public, anon, authenticated;
revoke all on function public.vulnflow_get_run_section(text, text, text, integer, integer, text) from public, anon, authenticated;
revoke all on function public.vulnflow_get_metrics_runs(text, integer) from public, anon, authenticated;

grant execute on function public.vulnflow_count_pending_runs(text, text) to service_role;
grant execute on function public.vulnflow_get_approval_detail(text, text, text) to service_role;
grant execute on function public.vulnflow_get_run_section(text, text, text, integer, integer, text) to service_role;
grant execute on function public.vulnflow_get_metrics_runs(text, integer) to service_role;
