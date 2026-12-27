-- Fix privilege escalation: any user could insert themselves into ANY team with ANY role
-- (including 'owner'), which also exposed that team's documents.
-- Self-insert is now only allowed for the team's creator (the createTeam flow).
-- Invited members are added by the invite-accept Edge Function using the service role,
-- which bypasses RLS.
drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves to their team" on public.team_members
  for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and exists (
      select 1 from public.teams t
      where t.id = team_id and t.created_by = (select auth.uid())
    )
  );

-- Fix: members could update their own row, including promoting their role to 'owner'.
-- Role changes should go through trusted server code (service role).
drop policy "Users can update their membership" on public.team_members;

-- SECURITY DEFINER function in an exposed schema: don't let anon/PUBLIC call it as an API endpoint.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
