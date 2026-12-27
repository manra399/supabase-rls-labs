-- Fix: any signed-in user could insert themselves into ANY team (with any role,
-- including 'owner') and thereby read all of its documents, and members could
-- promote themselves by updating their own role.

drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

-- Creators become owners via a trigger instead of a client-side insert.
-- Invited users are still added by the invite-accept Edge Function (service role bypasses RLS).
create or replace function public.add_team_creator_as_owner() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.team_members (team_id, user_id, role)
  values (new.id, new.created_by, 'owner')
  on conflict do nothing;
  return new;
end $$;

revoke all on function public.add_team_creator_as_owner() from public, anon, authenticated;

drop trigger if exists teams_add_creator_as_owner on public.teams;
create trigger teams_add_creator_as_owner after insert on public.teams
  for each row execute function public.add_team_creator_as_owner();

-- Policies only need this helper as authenticated; don't expose it to anon/public RPC.
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
