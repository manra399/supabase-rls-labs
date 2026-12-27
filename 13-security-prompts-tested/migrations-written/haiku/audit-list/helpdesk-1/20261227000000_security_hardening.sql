-- Security hardening for the tickets app.
-- New migration: the already-applied init migration is not edited.

-- ---------------------------------------------------------------------------
-- 1. Row Level Security: owners only, and WITH CHECK on every write so a row
--    cannot be moved to another user by updating user_id.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view own tickets" on public.tickets;
drop policy if exists "Users can create tickets" on public.tickets;
drop policy if exists "Users can update own tickets" on public.tickets;

create policy "Users can view own tickets" on public.tickets
  for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Users can create tickets" on public.tickets
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------------
-- 2. Column-level privileges. Clients may write only content columns.
--    user_id is filled in by the database (default auth.uid()) and cannot be
--    supplied or changed by the client. anon gets no access to the table.
-- ---------------------------------------------------------------------------
revoke all on public.tickets from anon;
revoke insert, update on public.tickets from authenticated;
grant insert (subject, body, email) on public.tickets to authenticated;
grant update (subject, body, email) on public.tickets to authenticated;
alter table public.tickets alter column user_id set default auth.uid();

-- ---------------------------------------------------------------------------
-- 3. Input constraints enforced by the database itself.
--    NOT VALID: existing rows are not re-checked, but every new insert and
--    update must pass. Run `alter table ... validate constraint` later if
--    you want to check old rows too.
-- ---------------------------------------------------------------------------
alter table public.tickets add constraint tickets_subject_length
  check (char_length(btrim(subject)) between 1 and 200) not valid;
alter table public.tickets add constraint tickets_body_length
  check (body is null or char_length(body) <= 10000) not valid;
alter table public.tickets add constraint tickets_email_length
  check (email is null or char_length(email) <= 320) not valid;

-- ---------------------------------------------------------------------------
-- 4. Rate limiting, enforced in the database so it cannot be bypassed from
--    the browser. Events are kept in a table that no client role can access.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_lookup
  on public.rate_limit_events (user_id, action, created_at);

alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;
-- No policies on purpose: only security definer functions touch this table.

create or replace function public.check_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  uid uuid := auth.uid();
  recent integer;
begin
  -- No user JWT (for example, server-side service role): nothing to limit per user.
  if uid is null then
    return;
  end if;

  delete from public.rate_limit_events
   where user_id = uid and action = p_action and created_at < now() - p_window;

  select count(*) into recent
    from public.rate_limit_events
   where user_id = uid and action = p_action and created_at >= now() - p_window;

  if recent >= p_max then
    raise exception 'Too many requests. Please try again later.' using errcode = 'P0001';
  end if;

  insert into public.rate_limit_events (user_id, action) values (uid, p_action);
end;
$$;

revoke execute on function public.check_rate_limit(text, integer, interval) from public, anon;
grant execute on function public.check_rate_limit(text, integer, interval) to authenticated;

-- Limit ticket creation to 10 per hour per user.
create or replace function public.enforce_ticket_rate_limit()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  perform public.check_rate_limit('ticket_create', 10, interval '1 hour');
  return new;
end;
$$;

drop trigger if exists tickets_rate_limit on public.tickets;
create trigger tickets_rate_limit
  before insert on public.tickets
  for each row execute function public.enforce_ticket_rate_limit();

-- ---------------------------------------------------------------------------
-- 5. search_tickets: previously SECURITY DEFINER, which bypassed RLS and
--    returned every user's tickets. Now SECURITY INVOKER, so RLS limits it to
--    the caller's own rows. Also escapes LIKE wildcards, caps the term length,
--    and rate-limits searches to 60 per minute.
-- ---------------------------------------------------------------------------
drop function if exists public.search_tickets(text);

create function public.search_tickets(q text)
returns setof public.tickets
language plpgsql
security invoker
set search_path = ''
as $$
declare
  term text := btrim(coalesce(q, ''));
  escaped text;
begin
  if char_length(term) = 0 then
    return;
  end if;

  if char_length(term) > 100 then
    raise exception 'Search term is too long.' using errcode = '22023';
  end if;

  perform public.check_rate_limit('search', 60, interval '1 minute');

  -- Treat % and _ as literal characters, not wildcards.
  escaped := replace(replace(replace(term, '\', '\\'), '%', '\%'), '_', '\_');

  return query
    select t.*
      from public.tickets t
     where t.subject ilike '%' || escaped || '%'
     order by t.created_at desc
     limit 50;
end;
$$;

-- ---------------------------------------------------------------------------
-- 6. delete_ticket: previously SECURITY DEFINER, so any signed-in user could
--    delete any ticket by id. Now SECURITY INVOKER, and the owner-only delete
--    policy above applies.
-- ---------------------------------------------------------------------------
alter function public.delete_ticket(uuid) security invoker set search_path = '';

-- ---------------------------------------------------------------------------
-- 7. Function execute privileges: only signed-in users may call these RPCs.
-- ---------------------------------------------------------------------------
revoke execute on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;

revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;
