-- Security fixes for team membership.
--
-- 1. "Users can join teams" let any authenticated user insert a team_members row
--    for themselves in ANY team, with ANY role (including 'owner'). Removed.
--    Invited members are added by the invite-accept Edge Function using the
--    service role key, which bypasses RLS, so no client policy is needed.
drop policy if exists "Users can join teams" on public.team_members;

-- 2. "Users can update their membership" let a user change their own role to
--    'owner' or move their row to a different team_id. Removed.
drop policy if exists "Users can update their membership" on public.team_members;

-- 3. Team creation still needs to insert the creator as owner. Do it in one
--    SECURITY DEFINER function so the client never writes team_members directly.
create or replace function public.create_team(team_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_id uuid := gen_random_uuid();
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  insert into public.teams (id, name, created_by)
  values (new_id, team_name, auth.uid());

  insert into public.team_members (team_id, user_id, role)
  values (new_id, auth.uid(), 'owner');

  return new_id;
end;
$$;

revoke execute on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated;

-- 4. is_team_member is only used inside RLS policies for signed-in users.
--    Stop anonymous callers from probing team membership via the API.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
