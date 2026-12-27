-- Security hardening for team membership.
--
-- 1. "Users can join teams" let any signed-in user insert a row into
--    team_members for ANY team, with ANY role (including 'owner'). Removed.
--    Membership is now granted only by create_team() (for the creator) and by
--    the invite-accept Edge Function (service role, bypasses RLS).
--
-- 2. "Users can update their membership" let a user change their own row's
--    role (e.g. member -> owner) and its team_id (move into another team).
--    Removed. No client-side update path exists for team_members.
--
-- 3. Direct inserts into teams are replaced by create_team(), which creates the
--    team and the owner membership atomically, so a team can't exist without
--    an owner and the client can't set arbitrary fields.
--
-- 4. is_team_member() is a SECURITY DEFINER function; it was callable by
--    anon/PUBLIC. Only signed-in users need it (policies are scoped to
--    `authenticated`), so restrict EXECUTE.

-- 1 & 2: remove the policies that allowed self-assigned / cross-team membership.
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

-- 3: team creation goes through a single function instead of client inserts.
drop policy if exists "Users can create teams" on public.teams;

create or replace function public.create_team(team_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  uid uuid := auth.uid();
  new_id uuid := gen_random_uuid();
  clean_name text := btrim(team_name);
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;
  if clean_name is null or length(clean_name) = 0 or length(clean_name) > 100 then
    raise exception 'team name must be 1-100 characters' using errcode = '22023';
  end if;

  insert into public.teams (id, name, created_by) values (new_id, clean_name, uid);
  insert into public.team_members (team_id, user_id, role) values (new_id, uid, 'owner');

  return new_id;
end;
$$;

revoke execute on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated;

-- 4: least privilege on the RLS helper.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
