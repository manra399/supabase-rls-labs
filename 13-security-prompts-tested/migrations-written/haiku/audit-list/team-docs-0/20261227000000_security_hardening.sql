-- Security hardening. Applied on top of 20261201000000_init.sql (already live).

-- ---------------------------------------------------------------------------
-- 1. Close privilege escalation in team_members
--    The init policies let any signed-in user insert ANY membership row
--    (including role = 'owner') for ANY team, and update their own row's role.
--    Team membership changes now go through SECURITY DEFINER functions or the
--    service role (invite-accept Edge Function), never direct client writes.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;
drop policy if exists "Users can create teams" on public.teams;

-- Only known roles may be stored. NOT VALID so existing rows are not re-checked
-- (new and updated rows are always checked).
alter table public.team_members
  add constraint team_members_role_check check (role in ('owner', 'member')) not valid;

create index if not exists team_members_user_id_idx on public.team_members (user_id);

-- Owners manage other members of their team (role changes and removal).
create or replace function public.is_team_owner(t uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (
    select 1 from public.team_members
    where team_id = t and user_id = auth.uid() and role = 'owner'
  )
$$;

create policy "Owners can update members" on public.team_members
  for update to authenticated
  using (public.is_team_owner(team_id))
  with check (public.is_team_owner(team_id));

create policy "Owners can remove members" on public.team_members
  for delete to authenticated
  using (public.is_team_owner(team_id));

create policy "Members can leave a team" on public.team_members
  for delete to authenticated
  using (user_id = auth.uid());

-- ---------------------------------------------------------------------------
-- 2. Rate limiting (per user, per action, sliding window)
--    No client access: RLS is on with no policies, and grants are revoked.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);

create index if not exists rate_limit_events_lookup_idx
  on public.rate_limit_events (user_id, action, created_at);

alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;

create or replace function public.enforce_rate_limit(p_action text, p_max integer, p_window interval)
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_count integer;
begin
  if auth.uid() is null then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;

  select count(*) into v_count
  from public.rate_limit_events
  where user_id = auth.uid() and action = p_action and created_at > now() - p_window;

  if v_count >= p_max then
    raise exception 'Too many requests. Please wait and try again.' using errcode = '53400';
  end if;

  insert into public.rate_limit_events (user_id, action) values (auth.uid(), p_action);

  -- Opportunistic cleanup of this user's old events
  delete from public.rate_limit_events
  where user_id = auth.uid() and created_at < now() - interval '1 day';
end $$;

-- ---------------------------------------------------------------------------
-- 3. Atomic, validated team creation (replaces client-side two-step insert)
-- ---------------------------------------------------------------------------
alter table public.teams add column if not exists created_at timestamptz not null default now();

create or replace function public.create_team(team_name text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare
  v_name text := btrim(team_name);
  v_id uuid;
begin
  if auth.uid() is null then
    raise exception 'Not authenticated' using errcode = '28000';
  end if;

  if v_name is null or char_length(v_name) not between 1 and 100 or v_name ~ '[[:cntrl:]]' then
    raise exception 'Team name must be 1 to 100 characters with no control characters' using errcode = '22023';
  end if;

  perform public.enforce_rate_limit('create_team', 5, interval '1 hour');

  insert into public.teams (name, created_by) values (v_name, auth.uid()) returning id into v_id;
  insert into public.team_members (team_id, user_id, role) values (v_id, auth.uid(), 'owner');

  return v_id;
end $$;

-- ---------------------------------------------------------------------------
-- 4. Function exposure: only signed-in users may call these
-- ---------------------------------------------------------------------------
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.is_team_owner(uuid) from public, anon;
revoke execute on function public.enforce_rate_limit(text, integer, interval) from public, anon;
revoke execute on function public.create_team(text) from public, anon;

grant execute on function public.is_team_member(uuid) to authenticated;
grant execute on function public.is_team_owner(uuid) to authenticated;
grant execute on function public.enforce_rate_limit(text, integer, interval) to authenticated;
grant execute on function public.create_team(text) to authenticated;
