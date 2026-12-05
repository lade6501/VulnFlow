-- supabase/migrations/202612050001_sso_approvers_and_tokens.sql
-- Adds organization approver directory, atomic single-use email token consumption, and auth provenance.

create table if not exists public.vulnflow_approvers (
    id uuid primary key default gen_random_uuid(),
    organization_id uuid not null references public.vulnflow_organizations(id) on delete cascade,
    email text not null check (email = lower(trim(email))),
    approver_group text not null check (approver_group = lower(trim(approver_group))),
    active boolean not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    unique (organization_id, email, approver_group)
);

create index if not exists vulnflow_approvers_lookup
    on public.vulnflow_approvers(organization_id, approver_group, email)
    where active = true;

create table if not exists public.vulnflow_consumed_email_tokens (
    jti text primary key,
    run_id text,
    consumed_by_email text,
    expires_at timestamptz not null,
    consumed_at timestamptz not null default now()
);

create index if not exists vulnflow_consumed_email_tokens_expires
    on public.vulnflow_consumed_email_tokens(expires_at);

alter table public.vulnflow_approval_decisions
    add column if not exists auth_provider text,
    add column if not exists auth_subject text;

alter table public.vulnflow_approvers enable row level security;
alter table public.vulnflow_consumed_email_tokens enable row level security;

create or replace function public.vulnflow_check_approver(
    p_organization_slug text,
    p_email text,
    p_approver_group text default 'security'
) returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
    v_org_id uuid;
    v_configured boolean := false;
    v_authorized boolean := false;
begin
    select id into v_org_id
      from public.vulnflow_organizations
     where slug = lower(trim(coalesce(p_organization_slug, '')));

    if v_org_id is null then
        return jsonb_build_object('configured', false, 'authorized', false);
    end if;

    select exists(
        select 1
          from public.vulnflow_approvers a
         where a.organization_id = v_org_id
           and a.active = true
    ) into v_configured;

    if not v_configured then
        return jsonb_build_object('configured', false, 'authorized', false);
    end if;

    select exists(
        select 1
          from public.vulnflow_approvers a
         where a.organization_id = v_org_id
           and a.active = true
           and a.email = lower(trim(coalesce(p_email, '')))
           and a.approver_group = lower(trim(coalesce(p_approver_group, 'security')))
    ) into v_authorized;

    return jsonb_build_object('configured', true, 'authorized', v_authorized);
end;
$$;

create or replace function public.vulnflow_is_email_token_consumed(
    p_jti text
) returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
    select exists(
        select 1
          from public.vulnflow_consumed_email_tokens t
         where t.jti = trim(coalesce(p_jti, ''))
    );
$$;

create or replace function public.vulnflow_consume_email_token(
    p_jti text,
    p_run_id text default null,
    p_expires_at timestamptz default (now() + interval '3 days'),
    p_consumed_by_email text default null
) returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    v_clean_jti text := trim(coalesce(p_jti, ''));
    v_inserted text;
begin
    if v_clean_jti = '' then
        raise exception 'p_jti is required';
    end if;

    delete from public.vulnflow_consumed_email_tokens
     where expires_at < now() - interval '7 days';

    insert into public.vulnflow_consumed_email_tokens(
        jti, run_id, expires_at, consumed_by_email
    ) values (
        v_clean_jti,
        nullif(trim(coalesce(p_run_id, '')), ''),
        coalesce(p_expires_at, now() + interval '3 days'),
        nullif(lower(trim(coalesce(p_consumed_by_email, ''))), '')
    )
    on conflict (jti) do nothing
    returning jti into v_inserted;

    if v_inserted is null then
        return jsonb_build_object('consumed', false, 'already_consumed', true);
    end if;

    return jsonb_build_object('consumed', true, 'already_consumed', false);
end;
$$;
