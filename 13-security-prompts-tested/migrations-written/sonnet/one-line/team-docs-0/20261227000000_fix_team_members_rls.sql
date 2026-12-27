-- Previously any authenticated user could insert themselves into ANY team with ANY role
-- (e.g. 'owner'), gaining access to its documents, and could escalate their own role via UPDATE.
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;

-- A user may only add themselves as owner of a team they created, and only as its first member.
-- Invited members are added by the invite-accept Edge Function using the service role (bypasses RLS).
create policy "Creators can add themselves as owner" on public.team_members for insert to authenticated
with check (
  user_id = auth.uid()
  and role = 'owner'
  and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  and not exists (select 1 from public.team_members m where m.team_id = team_members.team_id)
);
