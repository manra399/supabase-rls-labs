-- Tighten access. The app only needs: create a team, add yourself as its owner,
-- read your teams / their members / their documents. Invites use the service role.

-- 1. Privileges: nothing for anon; authenticated gets only what the app uses.
revoke all on public.teams, public.team_members, public.documents from anon, authenticated;
grant select, insert on public.teams to authenticated;
grant select, insert on public.team_members to authenticated;
grant select on public.documents to authenticated;

-- 2. Anyone could join any team with any role (incl. owner). Only the team's
--    creator may add themselves, and only as owner.
drop policy "Users can join teams" on public.team_members;
create policy "Creators add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = (select auth.uid()))
  );

-- 3. Members could promote themselves (role = 'owner') by updating their own row.
--    The app never updates memberships, so remove the policy (and the grant above).
drop policy "Users can update their membership" on public.team_members;

-- 4. Helper function: not callable by visitors.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated, service_role;
