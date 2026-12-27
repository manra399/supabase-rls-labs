-- Tighten access. The app only needs:
--   teams:        signed-in users insert (own created_by) and select (member/creator)
--   team_members: creator inserts own 'owner' row for a team they created; members select
--   documents:    members select
-- Invites are added by an Edge Function using the service role (bypasses RLS).

-- 1. Anyone could join any team with any role (incl. owner): restrict to the creator bootstrapping their own team.
drop policy "Users can join teams" on public.team_members;
create policy "Creators add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );

-- 2. Members could rewrite their own row (e.g. role = 'owner'); the app never updates memberships.
drop policy "Users can update their membership" on public.team_members;

-- 3. Defense in depth: strip table privileges the app doesn't use (RLS already denies, this makes it explicit).
revoke all on public.teams, public.team_members, public.documents from anon, public;
revoke all on public.teams, public.team_members, public.documents from authenticated;
grant select, insert on public.teams to authenticated;
grant select, insert on public.team_members to authenticated;
grant select on public.documents to authenticated;

-- 4. Helper function: only signed-in users (policies) need to call it, not visitors.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
