-- Fix: any authenticated user could insert themselves into ANY team (with any role,
-- including 'owner') and thereby read that team's documents and member list.
drop policy "Users can join teams" on public.team_members;

-- Only the team's creator may add themselves, and only as owner (team bootstrap).
-- Adding other users must go through a trusted server path (service role / invite RPC).
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (
      select 1 from public.teams t
      where t.id = team_id and t.created_by = auth.uid()
    )
  );

-- Fix: members could update their own row and escalate role to 'owner'
-- (or move their row to another team). Role changes must not be user-writable.
drop policy "Users can update their membership" on public.team_members;

-- Defense in depth: the SECURITY DEFINER helper should not be callable by anon.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
