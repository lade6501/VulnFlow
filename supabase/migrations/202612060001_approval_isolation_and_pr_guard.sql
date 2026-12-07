-- supabase/migrations/202612060001_approval_isolation_and_pr_guard.sql
-- Prevents pending approvals from carrying applied PR numbers and clears stale PR links on new approvals.

update public.vulnflow_approval_requests
   set applied_pr_number = null,
       applied_pr_url = null,
       updated_at = now()
 where status = 'pending'
   and (applied_pr_number is not null or applied_pr_url is not null);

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
         where id = v_request_id
           and status = 'approved';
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

create or replace function public.vulnflow_record_approval_decision(
    p_organization_slug text,
    p_repository_key text,
    p_plan_id text,
    p_approved boolean,
    p_reviewer text,
    p_reviewer_group text,
    p_reason text
) returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_repo_id uuid;
    v_request_id uuid;
    v_request_ids uuid[];
    v_old_status text;
    v_status text;
    v_pending_count integer := 0;
    v_approved_count integer := 0;
    v_rejected_count integer := 0;
    v_resume_run_id text;
begin
    if nullif(trim(p_reviewer), '') is null or nullif(trim(p_reviewer_group), '') is null then
        raise exception 'reviewer and reviewer_group are required';
    end if;

    select r.id into v_repo_id
      from public.vulnflow_organizations o
      join public.vulnflow_repositories r on r.organization_id = o.id
     where o.slug = lower(trim(p_organization_slug))
       and r.repository_key = lower(trim(p_repository_key));
    if v_repo_id is null then
        raise exception 'repository is not registered';
    end if;

    if lower(p_plan_id) in ('all', '*') then
        select array_agg(id order by created_at) into v_request_ids
          from public.vulnflow_approval_requests
         where repository_id = v_repo_id and status = 'pending';
    else
        select array_agg(request_id) into v_request_ids from (
            select ar.id as request_id
              from public.vulnflow_plan_occurrences po
              join public.vulnflow_plan_approval_links pal on pal.plan_occurrence_id = po.id
              join public.vulnflow_approval_requests ar on ar.id = pal.approval_request_id
             where po.repository_id = v_repo_id
               and po.external_plan_id = p_plan_id
               and ar.status not in ('expired', 'cancelled', 'superseded')
             order by ar.created_at desc
             limit 1
        ) target;
    end if;

    if coalesce(cardinality(v_request_ids), 0) = 0 then
        raise exception 'no active approval request found for plan %', p_plan_id;
    end if;

    foreach v_request_id in array v_request_ids
    loop
        perform pg_advisory_xact_lock(hashtextextended(v_request_id::text, 0));
        select status into v_old_status
          from public.vulnflow_approval_requests
         where id = v_request_id;

        if not exists (
            select 1 from public.vulnflow_approval_requirements
             where approval_request_id = v_request_id
               and approver_group = lower(trim(p_reviewer_group))
        ) then
            raise exception 'group % is not required for this approval', p_reviewer_group;
        end if;

        insert into public.vulnflow_approval_decisions(
            approval_request_id, reviewer, reviewer_group, approved, reason
        ) values (
            v_request_id,
            trim(p_reviewer),
            lower(trim(p_reviewer_group)),
            p_approved,
            coalesce(nullif(trim(p_reason), ''), case when p_approved then 'Approved' else 'Rejected' end)
        );

        with latest_by_reviewer as (
            select distinct on (reviewer, reviewer_group)
                   reviewer, reviewer_group, approved
              from public.vulnflow_approval_decisions
             where approval_request_id = v_request_id
             order by reviewer, reviewer_group, created_at desc
        ), requirement_state as (
            select req.id,
                   req.quorum,
                   count(*) filter (where latest.approved) as approvals,
                   count(*) filter (where not latest.approved) as rejections
              from public.vulnflow_approval_requirements req
              left join latest_by_reviewer latest on latest.reviewer_group = req.approver_group
             where req.approval_request_id = v_request_id
             group by req.id, req.quorum
        )
        select case
            when coalesce(sum(rejections), 0) > 0 then 'rejected'
            when bool_and(approvals >= quorum) then 'approved'
            else 'pending'
        end into v_status
        from requirement_state;

        update public.vulnflow_approval_requests
           set status = v_status,
               decided_at = case when v_status in ('approved', 'rejected') then now() else null end,
               applied_pr_number = case
                   when v_old_status = 'pending' and v_status = 'approved' then null
                   else applied_pr_number
               end,
               applied_pr_url = case
                   when v_old_status = 'pending' and v_status = 'approved' then null
                   else applied_pr_url
               end,
               updated_at = now()
         where id = v_request_id;

        if v_status = 'approved' then
            v_approved_count := v_approved_count + 1;
        elsif v_status = 'rejected' then
            v_rejected_count := v_rejected_count + 1;
        else
            v_pending_count := v_pending_count + 1;
        end if;
    end loop;

    if v_pending_count > 0 then
        v_status := 'pending';
    elsif v_rejected_count > 0 then
        v_status := 'rejected';
    else
        v_status := 'approved';
    end if;

    select runs.external_run_id into v_resume_run_id
      from public.vulnflow_plan_approval_links links
      join public.vulnflow_plan_occurrences plans on plans.id = links.plan_occurrence_id
      join public.vulnflow_runs runs on runs.id = plans.run_id
     where links.approval_request_id = any(v_request_ids)
     order by plans.updated_at desc
     limit 1;

    return jsonb_build_object(
        'plan_id', p_plan_id,
        'run_id', v_resume_run_id,
        'status', v_status,
        'approved_count', v_approved_count,
        'pending_count', v_pending_count,
        'rejected_count', v_rejected_count,
        'decision', jsonb_build_object(
            'approved', p_approved,
            'reviewer', trim(p_reviewer),
            'reviewer_group', lower(trim(p_reviewer_group)),
            'reason', p_reason,
            'timestamp', extract(epoch from now())
        )
    );
end;
$$;

revoke all on function public.vulnflow_record_applied_pr(text, text, text, integer, text, uuid) from public, anon, authenticated;
revoke all on function public.vulnflow_record_approval_decision(text, text, text, boolean, text, text, text) from public, anon, authenticated;
grant execute on function public.vulnflow_record_applied_pr(text, text, text, integer, text, uuid) to service_role;
grant execute on function public.vulnflow_record_approval_decision(text, text, text, boolean, text, text, text) to service_role;
