-- Security hardening for teams, team_members and documents.
-- Applied as a new migration because 20261201000000_init.sql is already live.

-- 1. Remove self-join. Any authenticated user could previously insert
--    themselves into any team with any role, including 'owner'.
drop policy if exists "Users can join teams" on public.team_members;

-- 2. Remove self-update. Members could previously change their own role
--    (e.g. to 'owner') or move their row to a different team_id.
drop policy if exists "Users can update their membership" on public.team_members;

-- 3. Creator becomes owner automatically, inside the database, so the
--    client no longer needs any write access to team_members.
create or replace function public.add_team_creator_as_owner()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.team_members (team_id, user_id, role)
  values (new.id, new.created_by, 'owner')
  on conflict (team_id, user_id) do nothing;
  return new;
end;
$$;

revoke execute on function public.add_team_creator_as_owner() from public, anon, authenticated;

drop trigger if exists teams_add_creator_as_owner on public.teams;
create trigger teams_add_creator_as_owner
  after insert on public.teams
  for each row execute function public.add_team_creator_as_owner();

-- Backfill: any team whose creator has no membership row gets one as owner.
insert into public.team_members (team_id, user_id, role)
select id, created_by, 'owner' from public.teams
on conflict (team_id, user_id) do nothing;

-- 4. Constrain roles. NOT VALID enforces the rule for new and updated rows
--    without failing on any pre-existing rows. Validate after auditing:
--      alter table public.team_members validate constraint team_members_role_check;
alter table public.team_members
  add constraint team_members_role_check check (role in ('owner', 'member')) not valid;

-- 5. Least-privilege grants. RLS already blocks most of these, but table
--    grants are a second layer and anon should have no access at all.
revoke all on public.teams, public.team_members, public.documents from anon;

revoke insert, update, delete on public.team_members from authenticated;
revoke update, delete on public.teams from authenticated;
revoke insert, update, delete on public.documents from authenticated;

-- 6. Stop exposing the membership helper to anonymous/public RPC callers.
--    Policies still need it for authenticated users.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
