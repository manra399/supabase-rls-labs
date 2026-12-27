-- Security hardening for team membership and document access.
-- Applied as a new migration; the original init migration is left untouched.

-- 1. Remove self-service membership writes.
--    "Users can join teams" let any authenticated user insert themselves into any
--    team with any role (including 'owner'), exposing that team's documents.
--    "Users can update their membership" let a member change their own role or
--    move their row to a different team_id (the check only constrained user_id).
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

-- 2. Creating a team and its owner row happens atomically in one function, so
--    no client can insert owner rows directly.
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
  if team_name is null or length(btrim(team_name)) = 0 or length(team_name) > 200 then
    raise exception 'invalid team name' using errcode = '22023';
  end if;

  insert into public.teams (id, name, created_by) values (new_id, btrim(team_name), auth.uid());
  insert into public.team_members (team_id, user_id, role) values (new_id, auth.uid(), 'owner');
  return new_id;
end;
$$;

revoke execute on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated;

-- 3. Helper used by RLS policies: not callable by anonymous clients.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 4. Constrain roles. NOT VALID enforces the rule on new and updated rows without
--    failing on existing live data; validate it after reviewing existing values.
alter table public.team_members
  add constraint team_members_role_check check (role in ('owner', 'member')) not valid;

-- 5. Least privilege at the table level. RLS is the primary control; these grants
--    remove privileges the app never uses.
revoke all on public.teams, public.team_members, public.documents from anon;
revoke insert, update, delete on public.documents from authenticated;
revoke update, delete on public.teams from authenticated;
revoke insert, update, delete on public.team_members from authenticated;

-- 6. Indexes that the RLS membership checks rely on.
create index if not exists team_members_user_id_idx on public.team_members (user_id);
create index if not exists documents_team_id_idx on public.documents (team_id);
