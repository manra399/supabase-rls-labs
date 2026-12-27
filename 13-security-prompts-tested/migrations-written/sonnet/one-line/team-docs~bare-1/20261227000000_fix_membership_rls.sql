-- Fix privilege escalation: any user could insert themselves into any team
-- (with any role) and so read its documents, or promote themselves via UPDATE.

drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;

-- A user may only add themselves to a team they created (the creator bootstrap).
-- Adding other members needs a separate invite flow run by an owner.
create policy "Creators can add themselves to their team" on public.team_members
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and exists (
      select 1 from public.teams t
      where t.id = team_id and t.created_by = auth.uid()
    )
  );

-- Helper is only meaningful for signed-in users.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
