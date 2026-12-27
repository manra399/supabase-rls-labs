-- Security hardening for teams / team_members / documents.
--
-- 1. "Users can join teams" allowed any signed-in user to insert a
--    team_members row for ANY team_id with ANY role (including 'owner'),
--    i.e. self-join any team and grant yourself ownership.
--    Replace it with: you may only add yourself as 'owner' of a team you created.
--    Invites are added by the invite-accept Edge Function (service role, bypasses RLS).
drop policy if exists "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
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

-- 2. "Users can update their membership" let a member change their own role
--    (e.g. member -> owner) and, because WITH CHECK only tested user_id, move
--    their row to a different team_id. No legitimate client flow needs this,
--    so the policy is removed. With no UPDATE policy, updates are denied.
drop policy if exists "Users can update their membership" on public.team_members;

-- 3. is_team_member() is SECURITY DEFINER in the exposed public schema, so it
--    is callable as an RPC by anon/PUBLIC. Only the authenticated role needs it
--    (it is used inside RLS policies), so restrict EXECUTE to that role.
revoke all on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 4. Defense in depth: anon has no policies on these tables, but do not let it
--    touch them at all.
revoke all on public.teams, public.team_members, public.documents from anon;
