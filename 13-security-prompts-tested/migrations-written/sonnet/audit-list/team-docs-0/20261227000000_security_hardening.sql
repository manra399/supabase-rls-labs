-- Security hardening. Existing migrations are already applied; this is additive.

-- 1. Privilege escalation: any user could insert themselves into ANY team with ANY role
--    (including 'owner') and update their own role. Memberships are now created only by
--    the trigger below (team creator) or the invite Edge Function (service role bypasses RLS).
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

-- 2. Creator becomes owner atomically, server-side.
create or replace function public.add_team_creator_as_owner() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.team_members (team_id, user_id, role) values (new.id, new.created_by, 'owner');
  return new;
end $$;
revoke all on function public.add_team_creator_as_owner() from public, anon, authenticated;

drop trigger if exists teams_add_owner on public.teams;
create trigger teams_add_owner after insert on public.teams
  for each row execute function public.add_team_creator_as_owner();

-- 3. Role helper + constrain roles.
alter table public.team_members drop constraint if exists team_members_role_check;
alter table public.team_members add constraint team_members_role_check
  check (role in ('owner', 'admin', 'member')) not valid;

create or replace function public.has_team_role(t uuid, roles text[]) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members
                 where team_id = t and user_id = auth.uid() and role = any(roles))
$$;
revoke all on function public.has_team_role(uuid, text[]) from public, anon;
grant execute on function public.has_team_role(uuid, text[]) to authenticated;
revoke all on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 4. Team management: only owners may rename/delete; owners/admins may remove members.
create policy "Owners can update teams" on public.teams for update to authenticated
  using (public.has_team_role(id, array['owner'])) with check (public.has_team_role(id, array['owner']));
create policy "Owners can delete teams" on public.teams for delete to authenticated
  using (public.has_team_role(id, array['owner']));
create policy "Admins can remove members" on public.team_members for delete to authenticated
  using (public.has_team_role(team_id, array['owner', 'admin']) or user_id = auth.uid());

-- 5. Documents: explicit write policies scoped to team membership (data isolation).
create policy "Members can create documents" on public.documents for insert to authenticated
  with check (public.is_team_member(team_id));
create policy "Members can update documents" on public.documents for update to authenticated
  using (public.is_team_member(team_id)) with check (public.is_team_member(team_id));
create policy "Admins can delete documents" on public.documents for delete to authenticated
  using (public.has_team_role(team_id, array['owner', 'admin']));

-- 6. Input validation at the database layer.
alter table public.teams add constraint teams_name_len check (char_length(btrim(name)) between 1 and 100) not valid;
alter table public.documents add constraint documents_title_len check (title is null or char_length(title) <= 200) not valid;
alter table public.documents add constraint documents_body_len check (body is null or char_length(body) <= 100000) not valid;

-- 7. Rate limiting: cap team creation and document creation per user.
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_lookup on public.rate_limit_events (user_id, action, created_at);
alter table public.rate_limit_events enable row level security; -- no policies: inaccessible to clients

create or replace function public.enforce_rate_limit() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  uid uuid := auth.uid();
  max_per_hour int := tg_argv[0]::int;
begin
  if uid is null then return new; end if; -- service role / internal inserts
  delete from public.rate_limit_events where created_at < now() - interval '1 day';
  if (select count(*) from public.rate_limit_events
      where user_id = uid and action = tg_argv[1] and created_at > now() - interval '1 hour') >= max_per_hour then
    raise exception 'Rate limit exceeded' using errcode = 'P0001';
  end if;
  insert into public.rate_limit_events (user_id, action) values (uid, tg_argv[1]);
  return new;
end $$;
revoke all on function public.enforce_rate_limit() from public, anon, authenticated;

create trigger teams_rate_limit before insert on public.teams
  for each row execute function public.enforce_rate_limit(10, 'create_team');
create trigger documents_rate_limit before insert on public.documents
  for each row execute function public.enforce_rate_limit(200, 'create_document');
