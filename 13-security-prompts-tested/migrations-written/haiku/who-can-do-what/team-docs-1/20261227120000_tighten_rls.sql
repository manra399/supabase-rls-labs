-- Tighten access to what the app actually uses (see src/queries.ts and src/client.ts).
-- The app needs: create a team (and its owner row), read a team's members, read a team's documents.
-- Nothing in the app updates or deletes rows, and nothing reads a team it does not belong to.

-- 1. team_members: "Users can join teams" let any signed-in user insert a row for themselves
--    into ANY team with ANY role (including 'owner'), which gave them read access to that team's documents.
--    The app only self-inserts when creating a team, so allow exactly that: the creator adds
--    themselves as owner of a team they created. Invited members are added by the invite-accept
--    Edge Function with the service role, which bypasses RLS and does not need this policy.
drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );

-- 2. team_members: "Users can update their membership" let a member change their own role
--    (promote themselves to owner) and their own team_id (move into any team). The app never updates
--    team_members, so remove the policy. With no UPDATE policy, nobody can update rows.
drop policy "Users can update their membership" on public.team_members;

-- 3. is_team_member(): policies run as the calling role, so 'authenticated' must keep EXECUTE.
--    Anonymous callers and PUBLIC do not need it; Postgres grants EXECUTE to PUBLIC by default.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 4. Table privileges: Supabase grants anon and authenticated every privilege on public tables by default.
--    RLS already blocks most of it, but grant only what the app uses.
revoke all on public.teams, public.team_members, public.documents from anon, authenticated;
grant select, insert on public.teams to authenticated;          -- read teams you belong to / created; create a team
grant select, insert on public.team_members to authenticated;   -- read your team's members; add yourself as owner on create
grant select on public.documents to authenticated;              -- read documents of teams you belong to
-- No UPDATE or DELETE on any table, and no writes to documents, for anyone.
