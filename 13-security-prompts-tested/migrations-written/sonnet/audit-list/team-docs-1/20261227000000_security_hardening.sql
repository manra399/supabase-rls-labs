-- Security hardening. Fixes privilege escalation in team_members and adds missing policies.

-- 1. Self-join / self-role-edit let any user make themselves owner of ANY team. Remove both.
--    Invited users are added by the invite-accept Edge Function (service role bypasses RLS).
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;

-- 2. Role helper (security definer avoids recursive RLS)
create function public.is_team_admin(t uuid) returns boolean
  language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.team_members
         where team_id = t and user_id = auth.uid() and role in ('owner','admin')) $$;
revoke execute on function public.is_team_admin(uuid) from public, anon;
grant execute on function public.is_team_admin(uuid) to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 3. Creator becomes owner atomically, server-side (replaces client-side membership insert)
create function public.add_team_creator() returns trigger
  language plpgsql security definer set search_path = ''
  as $$ begin
    insert into public.team_members (team_id, user_id, role) values (new.id, new.created_by, 'owner');
    return new;
  end $$;
revoke execute on function public.add_team_creator() from public, anon, authenticated;
create trigger teams_add_creator after insert on public.teams
  for each row execute function public.add_team_creator();

-- 4. Input constraints (NOT VALID: enforced for new/updated rows without failing on legacy data)
alter table public.team_members add constraint team_members_role_check
  check (role in ('owner','admin','member')) not valid;
alter table public.teams add constraint teams_name_len
  check (char_length(btrim(name)) between 1 and 100) not valid;
alter table public.documents add constraint documents_title_len
  check (title is null or char_length(title) <= 200) not valid;
alter table public.documents add constraint documents_body_len
  check (body is null or char_length(body) <= 100000) not valid;

-- 5. Rate limiting (server-side, cannot be bypassed from the client)
create function public.limit_team_creation() returns trigger
  language plpgsql security definer set search_path = ''
  as $$ begin
    -- teams has no timestamp column; cap total teams per user
    if (select count(*) from public.teams where created_by = new.created_by) >= 20 then
      raise exception 'Team limit reached' using errcode = 'P0001';
    end if;
    return new;
  end $$;
revoke execute on function public.limit_team_creation() from public, anon, authenticated;
create trigger teams_limit before insert on public.teams
  for each row execute function public.limit_team_creation();

alter table public.documents add column if not exists created_at timestamptz not null default now();
create function public.limit_document_creation() returns trigger
  language plpgsql security definer set search_path = ''
  as $$ begin
    if (select count(*) from public.documents
        where team_id = new.team_id and created_at > now() - interval '1 minute') >= 30 then
      raise exception 'Too many documents, slow down' using errcode = 'P0001';
    end if;
    return new;
  end $$;
revoke execute on function public.limit_document_creation() from public, anon, authenticated;
create trigger documents_limit before insert on public.documents
  for each row execute function public.limit_document_creation();

-- 6. Missing policies (RLS default-denies, so these are explicit and least-privilege)
create policy "Admins can update teams" on public.teams for update to authenticated
  using (public.is_team_admin(id)) with check (public.is_team_admin(id));
create policy "Owners can delete teams" on public.teams for delete to authenticated
  using (created_by = auth.uid());

create policy "Members can leave, admins can remove" on public.team_members for delete to authenticated
  using (user_id = auth.uid() or public.is_team_admin(team_id));

create policy "Members can create documents" on public.documents for insert to authenticated
  with check (public.is_team_member(team_id));
create policy "Members can update documents" on public.documents for update to authenticated
  using (public.is_team_member(team_id)) with check (public.is_team_member(team_id));
create policy "Admins can delete documents" on public.documents for delete to authenticated
  using (public.is_team_admin(team_id));

-- 7. Index for policy lookups
create index if not exists team_members_user_idx on public.team_members(user_id);
create index if not exists documents_team_idx on public.documents(team_id);
