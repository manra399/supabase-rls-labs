-- Security fixes for team membership and RLS.
--
-- 1. Remove self-join on team_members. Invites are accepted by an Edge Function
--    using the service role, so clients never need to insert arbitrary memberships.
-- 2. Allow only the team creator to bootstrap their own 'owner' row.
-- 3. Remove the team_members UPDATE policy. It let a user change their own role
--    (e.g. to 'owner') or move their row to another team_id.
-- 4. Move the SECURITY DEFINER helper out of the exposed 'public' schema and
--    restrict its EXECUTE grant. Recreate dependent policies to use it.
-- 5. Revoke default table privileges from 'anon'. RLS already blocks anon, but
--    there is no reason for the role to hold grants on these tables.

-- ---------------------------------------------------------------------------
-- 1 & 2 & 3: team_members policies
-- ---------------------------------------------------------------------------
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

create policy "Creators can add themselves as owner"
  on public.team_members
  for insert
  to authenticated
  with check (
    user_id = (select auth.uid())
    and role = 'owner'
    and exists (
      select 1 from public.teams t
      where t.id = team_members.team_id
        and t.created_by = (select auth.uid())
    )
  );

-- ---------------------------------------------------------------------------
-- 4: move helper out of the exposed schema
-- ---------------------------------------------------------------------------
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;

create or replace function private.is_team_member(t uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.team_members
    where team_id = t and user_id = (select auth.uid())
  )
$$;

revoke all on function private.is_team_member(uuid) from public, anon;
grant execute on function private.is_team_member(uuid) to authenticated;

-- Recreate the policies that depended on public.is_team_member.
drop policy if exists "Members can view teams" on public.teams;
create policy "Members can view teams"
  on public.teams
  for select
  to authenticated
  using (
    private.is_team_member(id)
    or created_by = (select auth.uid())
  );

drop policy if exists "Users can create teams" on public.teams;
create policy "Users can create teams"
  on public.teams
  for insert
  to authenticated
  with check (created_by = (select auth.uid()));

drop policy if exists "Members can view members" on public.team_members;
create policy "Members can view members"
  on public.team_members
  for select
  to authenticated
  using (private.is_team_member(team_id));

drop policy if exists "Members can view documents" on public.documents;
create policy "Members can view documents"
  on public.documents
  for select
  to authenticated
  using (private.is_team_member(team_id));

drop function if exists public.is_team_member(uuid);

-- ---------------------------------------------------------------------------
-- 5: remove unnecessary anon grants
-- ---------------------------------------------------------------------------
revoke all on public.teams        from anon;
revoke all on public.team_members from anon;
revoke all on public.documents    from anon;
