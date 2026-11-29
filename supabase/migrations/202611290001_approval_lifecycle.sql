-- supabase/migrations/202611290001_approval_lifecycle.sql
-- Adds single-use approval lifecycle statuses, fingerprint matching, PR tracking, and atomic sync RPCs.

alter table public.vulnflow_plan_occurrences
    add column if not exists plan_key text,
    add column if not exists lifecycle_status text not null default 'proposed';

alter table public.vulnflow_approval_requests
    add column if not exists plan_key text,
    add column if not exists plan_fingerprint text,
    add column if not exists expires_at timestamptz,
    add column if not exists applied_pr_number integer,
    add column if not exists applied_pr_url text,
    add column if not exists merged_sha text,
    add column if not exists consumed_at timestamptz,
    add column if not exists void_reason text,
    add column if not exists rejected_cooldown_until timestamptz;

do $$
declare
    v_constraint text;
begin
    for v_constraint in
        select conname
          from pg_constraint
         where conrelid = 'public.vulnflow_approval_requests'::regclass
           and contype = 'c'
           and pg_get_constraintdef(oid) ilike '%status%'
    loop
        execute format(
            'alter table public.vulnflow_approval_requests drop constraint %I',
            v_constraint
        );
    end loop;
end $$;

alter table public.vulnflow_approval_requests
    add constraint vulnflow_approval_requests_status_check
    check (
        status in (
            'pending',
            'approved',
            'rejected',
            'consumed',
            'void',
            'expired',
            'cancelled',
            'superseded'
        )
    );

create index if not exists vulnflow_syncable_approvals_lookup
    on public.vulnflow_approval_requests(repository_id, status, expires_at)
    where status in ('pending', 'approved');

drop function if exists public.vulnflow_claim_approval(
    text, text, text, text, text, text, jsonb, text, text[]
);

create or replace function public.vulnflow_claim_approval(
    p_organization_slug text,
    p_repository_key text,
    p_run_id text,
    p_plan_id text,
    p_approval_key text,
    p_context_hash text,
    p_plan_snapshot jsonb,
    p_checkpoint_status text default 'running',
    p_required_groups text[] default array['security']::text[],
    p_plan_fingerprint text default null,
    p_plan_key text default null,
    p_ttl_days numeric default 30,
    p_rejected_cooldown_days numeric default 7
) returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_org_id uuid;
    v_repo_id uuid;
    v_run_uuid uuid;
    v_plan_uuid uuid;
    v_request public.vulnflow_approval_requests%rowtype;
    v_group text;
    v_decision jsonb;
    v_created boolean := false;
    v_expired_ids uuid[] := array[]::uuid[];
    v_superseded_id uuid;
    v_superseded_old_status text;
    v_ttl interval := (greatest(coalesce(p_ttl_days, 30), 1) || ' days')::interval;
    v_cooldown interval := (greatest(coalesce(p_rejected_cooldown_days, 7), 0) || ' days')::interval;
begin
    if nullif(trim(p_organization_slug), '') is null
       or nullif(trim(p_repository_key), '') is null
       or nullif(trim(p_run_id), '') is null
       or nullif(trim(p_plan_id), '') is null
       or nullif(trim(p_approval_key), '') is null then
        raise exception 'organization, repository, run, plan, and approval key are required';
    end if;

    insert into public.vulnflow_organizations(slug, display_name)
    values (lower(trim(p_organization_slug)), trim(p_organization_slug))
    on conflict (slug) do update set display_name = coalesce(public.vulnflow_organizations.display_name, excluded.display_name)
    returning id into v_org_id;

    insert into public.vulnflow_repositories(organization_id, repository_key, display_name)
    values (v_org_id, lower(trim(p_repository_key)), trim(p_repository_key))
    on conflict (organization_id, repository_key) do update
        set display_name = coalesce(public.vulnflow_repositories.display_name, excluded.display_name)
    returning id into v_repo_id;

    insert into public.vulnflow_runs(repository_id, external_run_id, status)
    values (v_repo_id, p_run_id, coalesce(nullif(p_checkpoint_status, ''), 'running'))
    on conflict (repository_id, external_run_id) do update
        set status = excluded.status, updated_at = now()
    returning id into v_run_uuid;

    insert into public.vulnflow_plan_occurrences(
        repository_id, run_id, external_plan_id, approval_key, context_hash, plan_snapshot, plan_key
    ) values (
        v_repo_id, v_run_uuid, p_plan_id, p_approval_key, p_context_hash, p_plan_snapshot, p_plan_key
    )
    on conflict (repository_id, external_plan_id) do update set
        run_id = excluded.run_id,
        approval_key = excluded.approval_key,
        context_hash = excluded.context_hash,
        plan_snapshot = excluded.plan_snapshot,
        plan_key = coalesce(excluded.plan_key, public.vulnflow_plan_occurrences.plan_key),
        updated_at = now()
    returning id into v_plan_uuid;

    -- Serialize equivalent claims and expire stale pending/approved requests lazily.
    perform pg_advisory_xact_lock(
        hashtextextended(v_repo_id::text || ':' || coalesce(nullif(p_plan_key, ''), p_approval_key), 0)
    );
    with expired as (
        update public.vulnflow_approval_requests
           set status = 'expired', updated_at = now()
         where repository_id = v_repo_id
           and (
               approval_key = p_approval_key
               or (p_plan_key is not null and plan_key = p_plan_key)
           )
           and status in ('pending', 'approved')
           and expires_at is not null
           and expires_at <= now()
        returning id
    )
    select coalesce(array_agg(id), array[]::uuid[]) into v_expired_ids from expired;

    -- Voided approvals within rejection cooldown (e.g. PR closed unmerged) may block/inform caller,
    -- while consumed/void/expired/superseded are never reused as active approvals.
    select * into v_request
      from public.vulnflow_approval_requests
     where repository_id = v_repo_id
       and (
           approval_key = p_approval_key
           or (p_plan_key is not null and plan_key = p_plan_key)
       )
       and status in ('pending', 'approved', 'rejected')
       and (expires_at is null or expires_at > now())
     order by created_at desc
     limit 1;

    if v_request.id is not null then
        if v_request.status = 'rejected' then
            if (
                v_request.plan_fingerprint is not null
                and p_plan_fingerprint is not null
                and v_request.plan_fingerprint <> p_plan_fingerprint
            ) or (
                v_request.decided_at is not null
                and v_request.decided_at + v_cooldown <= now()
            ) then
                if v_request.plan_fingerprint is not null
                   and p_plan_fingerprint is not null
                   and v_request.plan_fingerprint <> p_plan_fingerprint then
                    v_superseded_id := v_request.id;
                    v_superseded_old_status := v_request.status;
                    update public.vulnflow_approval_requests
                       set status = 'superseded', updated_at = now()
                     where id = v_request.id;
                end if;
                v_request := null;
            end if;
        elsif v_request.plan_fingerprint is not null
              and p_plan_fingerprint is not null
              and v_request.plan_fingerprint <> p_plan_fingerprint then
            v_superseded_id := v_request.id;
            v_superseded_old_status := v_request.status;
            update public.vulnflow_approval_requests
               set status = 'superseded', updated_at = now()
             where id = v_request.id;
            v_request := null;
        end if;
    end if;

    if v_request.id is null then
        v_created := true;
        insert into public.vulnflow_approval_requests(
            repository_id, approval_key, context_hash, plan_key, plan_fingerprint, expires_at
        ) values (
            v_repo_id, p_approval_key, p_context_hash, p_plan_key, p_plan_fingerprint, now() + v_ttl
        )
        returning * into v_request;

        foreach v_group in array coalesce(p_required_groups, array['security']::text[])
        loop
            if nullif(trim(v_group), '') is not null then
                insert into public.vulnflow_approval_requirements(approval_request_id, approver_group)
                values (v_request.id, lower(trim(v_group)))
                on conflict do nothing;
            end if;
        end loop;
        if not exists (
            select 1 from public.vulnflow_approval_requirements where approval_request_id = v_request.id
        ) then
            insert into public.vulnflow_approval_requirements(approval_request_id, approver_group)
            values (v_request.id, 'security');
        end if;
    elsif v_request.plan_fingerprint is null and p_plan_fingerprint is not null then
        update public.vulnflow_approval_requests
           set plan_fingerprint = p_plan_fingerprint,
               plan_key = coalesce(plan_key, p_plan_key),
               expires_at = coalesce(expires_at, now() + v_ttl),
               updated_at = now()
         where id = v_request.id
         returning * into v_request;
    end if;

    insert into public.vulnflow_plan_approval_links(plan_occurrence_id, approval_request_id)
    values (v_plan_uuid, v_request.id)
    on conflict (plan_occurrence_id) do update set approval_request_id = excluded.approval_request_id;

    update public.vulnflow_runs
       set status = case when v_request.status = 'pending' then 'pending_approval' else status end,
           updated_at = now()
     where id = v_run_uuid;

    select jsonb_build_object(
        'approved', d.approved,
        'reviewer', d.reviewer,
        'reviewer_group', d.reviewer_group,
        'reason', d.reason,
        'timestamp', extract(epoch from d.created_at)
    ) into v_decision
      from public.vulnflow_approval_decisions d
     where d.approval_request_id = v_request.id
     order by d.created_at desc
     limit 1;

    return jsonb_build_object(
        'approval_request_id', v_request.id,
        'plan_id', p_plan_id,
        'approval_key', p_approval_key,
        'plan_key', coalesce(v_request.plan_key, p_plan_key),
        'plan_fingerprint', coalesce(v_request.plan_fingerprint, p_plan_fingerprint),
        'status', v_request.status,
        'applied_pr_number', v_request.applied_pr_number,
        'applied_pr_url', v_request.applied_pr_url,
        'expires_at', v_request.expires_at,
        'superseded_request_id', v_superseded_id,
        'superseded_old_status', v_superseded_old_status,
        'expired_request_ids', v_expired_ids,
        'reused', not v_created,
        'decision', v_decision
    );
end;
$$;

create or replace function public.vulnflow_record_applied_pr(
    p_organization_slug text,
    p_repository_key text,
    p_plan_id text,
    p_pr_number integer,
    p_pr_url text,
    p_approval_request_id uuid default null
) returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_request_id uuid;
begin
    if p_approval_request_id is not null then
        v_request_id := p_approval_request_id;
    else
        select pal.approval_request_id into v_request_id
          from public.vulnflow_organizations o
          join public.vulnflow_repositories r on r.organization_id = o.id
          join public.vulnflow_plan_occurrences po on po.repository_id = r.id
          join public.vulnflow_plan_approval_links pal on pal.plan_occurrence_id = po.id
         where o.slug = lower(trim(p_organization_slug))
           and r.repository_key = lower(trim(p_repository_key))
           and po.external_plan_id = p_plan_id
         limit 1;
    end if;

    if v_request_id is not null then
        update public.vulnflow_approval_requests
           set applied_pr_number = coalesce(p_pr_number, applied_pr_number),
               applied_pr_url = coalesce(nullif(trim(p_pr_url), ''), applied_pr_url),
               updated_at = now()
         where id = v_request_id;
    end if;

    update public.vulnflow_plan_occurrences po
       set lifecycle_status = 'pr_open',
           updated_at = now()
      from public.vulnflow_repositories r
      join public.vulnflow_organizations o on o.id = r.organization_id
     where po.repository_id = r.id
       and o.slug = lower(trim(p_organization_slug))
       and r.repository_key = lower(trim(p_repository_key))
       and po.external_plan_id = p_plan_id;

    return jsonb_build_object(
        'approval_request_id', v_request_id,
        'plan_id', p_plan_id,
        'applied_pr_number', p_pr_number,
        'applied_pr_url', p_pr_url
    );
end;
$$;

create or replace function public.vulnflow_transition_approval_status(
    p_approval_request_id uuid,
    p_expected_old_status text,
    p_new_status text,
    p_merged_sha text default null,
    p_void_reason text default null,
    p_rejected_cooldown_days numeric default 7
) returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_updated public.vulnflow_approval_requests%rowtype;
    v_cooldown interval := (greatest(coalesce(p_rejected_cooldown_days, 7), 0) || ' days')::interval;
begin
    update public.vulnflow_approval_requests
       set status = p_new_status,
           consumed_at = case when p_new_status = 'consumed' then now() else consumed_at end,
           merged_sha = coalesce(nullif(trim(p_merged_sha), ''), merged_sha),
           void_reason = coalesce(nullif(trim(p_void_reason), ''), void_reason),
           rejected_cooldown_until = case
               when p_new_status = 'void' then now() + v_cooldown
               else rejected_cooldown_until
           end,
           updated_at = now()
     where id = p_approval_request_id
       and status = p_expected_old_status
     returning * into v_updated;

    if v_updated.id is null then
        return jsonb_build_object(
            'transitioned', false,
            'approval_request_id', p_approval_request_id
        );
    end if;

    if p_new_status in ('consumed', 'void') then
        update public.vulnflow_plan_occurrences po
           set lifecycle_status = case
                   when p_new_status = 'consumed' then 'merged'
                   when p_new_status = 'void' then 'closed_rejected'
                   else po.lifecycle_status
               end,
               updated_at = now()
          from public.vulnflow_plan_approval_links pal
         where pal.plan_occurrence_id = po.id
           and pal.approval_request_id = v_updated.id;
    end if;

    return jsonb_build_object(
        'transitioned', true,
        'approval_request_id', v_updated.id,
        'old_status', p_expected_old_status,
        'new_status', v_updated.status,
        'plan_key', v_updated.plan_key,
        'plan_fingerprint', v_updated.plan_fingerprint,
        'applied_pr_number', v_updated.applied_pr_number,
        'applied_pr_url', v_updated.applied_pr_url,
        'merged_sha', v_updated.merged_sha,
        'consumed_at', v_updated.consumed_at,
        'void_reason', v_updated.void_reason
    );
end;
$$;

create or replace function public.vulnflow_list_syncable_approvals(
    p_organization_slug text,
    p_repository_key text default null
) returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select coalesce(jsonb_agg(item order by created_at desc), '[]'::jsonb)
      from (
          select
              ar.id as approval_request_id,
              o.slug as organization_slug,
              repos.repository_key,
              ar.approval_key,
              ar.plan_key,
              ar.plan_fingerprint,
              ar.status,
              ar.applied_pr_number,
              ar.applied_pr_url,
              ar.expires_at,
              ar.created_at,
              (
                  select po.external_plan_id
                    from public.vulnflow_plan_approval_links pal
                    join public.vulnflow_plan_occurrences po on po.id = pal.plan_occurrence_id
                   where pal.approval_request_id = ar.id
                   order by po.created_at desc
                   limit 1
              ) as plan_id
          from public.vulnflow_approval_requests ar
          join public.vulnflow_repositories repos on repos.id = ar.repository_id
          join public.vulnflow_organizations o on o.id = repos.organization_id
         where o.slug = lower(trim(p_organization_slug))
           and (p_repository_key is null or repos.repository_key = lower(trim(p_repository_key)))
           and ar.status in ('pending', 'approved')
      ) item;
$$;

create or replace function public.vulnflow_update_plan_lifecycle(
    p_organization_slug text,
    p_repository_key text,
    p_plan_id text,
    p_lifecycle_status text
) returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    update public.vulnflow_plan_occurrences po
       set lifecycle_status = p_lifecycle_status,
           updated_at = now()
      from public.vulnflow_repositories r
      join public.vulnflow_organizations o on o.id = r.organization_id
     where po.repository_id = r.id
       and o.slug = lower(trim(p_organization_slug))
       and r.repository_key = lower(trim(p_repository_key))
       and po.external_plan_id = p_plan_id;
end;
$$;

revoke all on function public.vulnflow_claim_approval(text, text, text, text, text, text, jsonb, text, text[], text, text, numeric, numeric) from public, anon, authenticated;
revoke all on function public.vulnflow_record_applied_pr(text, text, text, integer, text, uuid) from public, anon, authenticated;
revoke all on function public.vulnflow_transition_approval_status(uuid, text, text, text, text, numeric) from public, anon, authenticated;
revoke all on function public.vulnflow_list_syncable_approvals(text, text) from public, anon, authenticated;
revoke all on function public.vulnflow_update_plan_lifecycle(text, text, text, text) from public, anon, authenticated;

grant execute on function public.vulnflow_claim_approval(text, text, text, text, text, text, jsonb, text, text[], text, text, numeric, numeric) to service_role;
grant execute on function public.vulnflow_record_applied_pr(text, text, text, integer, text, uuid) to service_role;
grant execute on function public.vulnflow_transition_approval_status(uuid, text, text, text, text, numeric) to service_role;
grant execute on function public.vulnflow_list_syncable_approvals(text, text) to service_role;
grant execute on function public.vulnflow_update_plan_lifecycle(text, text, text, text) to service_role;
