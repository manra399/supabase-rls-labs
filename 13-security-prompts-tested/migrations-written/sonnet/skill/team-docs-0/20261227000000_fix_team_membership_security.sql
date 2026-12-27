-- Fix privilege escalation: any user could insert themselves into any team
-- (with any role, e.g. 'owner') and read its documents.
drop policy "Users can join teams" on public.team_members;

-- Only the team's creator may add themselves, and only as owner (bootstrap).
-- Invited members are added by the invite-accept Edge Function (service role).
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and role = 'owner'
    and exists (
      select 1 from public.teams t
      where t.id = team_id and t.created_by = (select auth.uid())
    )
  );

-- Users could change their own role (e.g. member -> owner). Roles are now
-- managed only by trusted server-side code.
drop policy "Users can update their membership" on public.team_members;

-- SECURITY DEFINER helper: not callable by anon/PUBLIC; policies only need authenticated.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
