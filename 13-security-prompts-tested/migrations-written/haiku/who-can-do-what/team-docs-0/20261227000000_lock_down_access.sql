-- Tighten access found in review. Earlier migrations are already applied, so this only changes access.

-- 1. team_members: any signed-in user could insert a row for any team, as owner.
drop policy if exists "Users can join teams" on public.team_members;

-- 2. team_members: members could change their own role or move their row to another team_id.
--    The app never updates membership rows.
drop policy if exists "Users can update their membership" on public.team_members;

-- 3. Keep the app's createTeam flow: the creator adds only themselves, as owner, to a team they created.
--    Invited members are added by the invite-accept Edge Function with the service role.
create policy "Creators join their own team as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (
      select 1 from public.teams t
      where t.id = team_members.team_id and t.created_by = auth.uid()
    )
  );

-- 4. Table privileges: RLS already blocks writes without a policy, but remove the grants too.
--    anon gets nothing. authenticated keeps only what a policy allows.
revoke all on public.teams, public.team_members, public.documents from anon;
revoke update, delete on public.teams from authenticated;
revoke update, delete on public.team_members from authenticated;
revoke insert, update, delete on public.documents from authenticated;

-- 5. Function: only signed-in users need is_team_member (it is called from RLS policies).
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
