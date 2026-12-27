-- Security hardening. Applied as a new migration; the init migration is left untouched.
--
-- Fixes:
--   * Any signed-in user could insert themselves into any team with role 'owner'
--     ("Users can join teams" had no restriction on team_id or role).
--   * Any member could update their own row, including promoting themselves to 'owner'
--     ("Users can update their membership" had no column restriction).
--   * Documents had no write policies, so there was no role-based write control.
--   * No database-side input constraints, and no rate limiting on writes.

-- ---------------------------------------------------------------------------
-- 1. Helper functions
-- ---------------------------------------------------------------------------

-- Role-aware membership check used by RLS policies.
-- SECURITY DEFINER with a fixed search_path so RLS evaluation cannot be hijacked
-- by objects placed earlier in the caller's search_path.
create or replace function public.has_team_role(t uuid, roles text[])
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.team_members tm
    where tm.team_id = t
      and tm.user_id = auth.uid()
      and tm.role = any (roles)
  )
$$;

-- Helper functions must not be callable by anonymous or public roles.
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.has_team_role(uuid, text[]) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
grant execute on function public.has_team_role(uuid, text[]) to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Remove the policies that allowed privilege escalation
-- ---------------------------------------------------------------------------

drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;
-- Teams are now created only through public.create_team(), which also writes the owner row atomically.
drop policy if exists "Users can create teams" on public.teams;

-- ---------------------------------------------------------------------------
-- 3. Least-privilege grants (RLS is the second layer, these are the first)
-- ---------------------------------------------------------------------------

revoke all on public.teams, public.team_members, public.documents from anon;

revoke insert, update, delete on public.teams from authenticated;
revoke insert on public.team_members from authenticated;
-- Only the role column of a membership may be changed (by owners, see policies below).
-- user_id and team_id are fixed once a membership exists.
revoke update on public.team_members from authenticated;
grant update (role) on public.team_members to authenticated;

-- ---------------------------------------------------------------------------
-- 4. Role-based policies
-- ---------------------------------------------------------------------------

-- team_members: members can view (existing policy "Members can view members" is kept).
-- Only owners may change roles.
create policy "Owners can change member roles" on public.team_members
  for update to authenticated
  using (public.has_team_role(team_id, array['owner']))
  with check (public.has_team_role(team_id, array['owner']));

-- Leave your own membership, owners can remove anyone, admins can remove plain members.
create policy "Leave or remove team members" on public.team_members
  for delete to authenticated
  using (
    user_id = auth.uid()
    or public.has_team_role(team_id, array['owner'])
    or (public.has_team_role(team_id, array['admin']) and role = 'member')
  );

-- documents: owners, admins and members can write; only owners and admins can delete.
-- Existing policy "Members can view documents" is kept.
create policy "Editors can create documents" on public.documents
  for insert to authenticated
  with check (public.has_team_role(team_id, array['owner', 'admin', 'member']));

create policy "Editors can update documents" on public.documents
  for update to authenticated
  using (public.has_team_role(team_id, array['owner', 'admin', 'member']))
  with check (public.has_team_role(team_id, array['owner', 'admin', 'member']));

create policy "Admins can delete documents" on public.documents
  for delete to authenticated
  using (public.has_team_role(team_id, array['owner', 'admin']));

-- ---------------------------------------------------------------------------
-- 5. Input constraints
-- NOT VALID: enforced for every new or changed row, without failing on any
-- legacy rows that predate these rules. Run VALIDATE CONSTRAINT once the data is clean.
-- ---------------------------------------------------------------------------

alter table public.teams
  add constraint teams_name_length check (char_length(name) between 1 and 100) not valid;

alter table public.team_members
  add constraint team_members_role_valid check (role in ('owner', 'admin', 'member')) not valid;

alter table public.documents
  add constraint documents_title_length check (title is null or char_length(title) <= 200) not valid;

alter table public.documents
  add constraint documents_body_length check (body is null or char_length(body) <= 100000) not valid;

-- Indexes that the RLS policies rely on (they run on every row access).
create index if not exists team_members_user_id_idx on public.team_members (user_id);
create index if not exists documents_team_id_idx on public.documents (team_id);

-- ---------------------------------------------------------------------------
-- 6. Rate limiting (server side, cannot be bypassed from the client)
-- ---------------------------------------------------------------------------

create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);

create index if not exists rate_limit_events_lookup
  on public.rate_limit_events (user_id, action, created_at);

-- No policies: clients can neither read nor write this table directly.
alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;

-- Counts this user's recent events for an action and rejects the call when the limit is reached.
create or replace function public.enforce_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_count integer;
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  -- Keep the table small: drop this user's events older than a day.
  delete from public.rate_limit_events
  where user_id = v_uid and created_at < now() - interval '1 day';

  select count(*) into v_count
  from public.rate_limit_events
  where user_id = v_uid
    and action = p_action
    and created_at > now() - p_window;

  if v_count >= p_max then
    raise exception 'rate_limited' using errcode = '53400';
  end if;

  insert into public.rate_limit_events (user_id, action) values (v_uid, p_action);
end;
$$;

-- Only callable from other SECURITY DEFINER functions (which run as the owner).
revoke execute on function public.enforce_rate_limit(text, integer, interval) from public, anon, authenticated;

-- Document writes: 60 per minute per user. Skipped for service-role writes (no auth.uid()).
create or replace function public.limit_document_writes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if auth.uid() is not null then
    perform public.enforce_rate_limit('write_document', 60, interval '1 minute');
  end if;
  return new;
end;
$$;

revoke execute on function public.limit_document_writes() from public, anon, authenticated;

drop trigger if exists documents_rate_limit on public.documents;
create trigger documents_rate_limit
  before insert or update on public.documents
  for each row execute function public.limit_document_writes();

-- ---------------------------------------------------------------------------
-- 7. Team creation as one atomic, validated, rate-limited operation
-- ---------------------------------------------------------------------------

create or replace function public.create_team(p_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := auth.uid();
  v_name text := btrim(p_name);
  v_id uuid;
begin
  if v_uid is null then
    raise exception 'not_authenticated' using errcode = '28000';
  end if;

  perform public.enforce_rate_limit('create_team', 5, interval '1 hour');

  if v_name is null
     or char_length(v_name) < 1
     or char_length(v_name) > 100
     or v_name ~ '[[:cntrl:]]' then
    raise exception 'invalid_team_name' using errcode = '22023';
  end if;

  insert into public.teams (name, created_by) values (v_name, v_uid)
  returning id into v_id;

  insert into public.team_members (team_id, user_id, role) values (v_id, v_uid, 'owner');

  return v_id;
end;
$$;

revoke execute on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated;
