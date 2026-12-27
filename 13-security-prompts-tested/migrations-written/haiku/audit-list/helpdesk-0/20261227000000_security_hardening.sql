-- Security hardening for the tickets feature.
-- Written as a new migration because 20261201000000_init.sql is already applied.

-- 1. Input constraints. NOT VALID means existing rows are not re-checked, but
--    every new or updated row must satisfy them.
alter table public.tickets
  add constraint tickets_subject_length
    check (char_length(btrim(subject)) between 1 and 200) not valid,
  add constraint tickets_body_length
    check (body is null or char_length(body) <= 5000) not valid,
  add constraint tickets_email_format
    check (email is null or (char_length(email) <= 254
      and email ~* '^[^@[:space:]]{1,64}@[^@[:space:]]+\.[^@[:space:]]{2,}$')) not valid;

-- 2. Row Level Security policies.
--    Update: the WITH CHECK clause stops a user from moving a ticket to another user_id.
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

--    Delete: there was no delete policy before, so deletes were silently blocked
--    or relied on the insecure function. Owners can now delete their own rows.
drop policy if exists "Users can delete own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- 3. Anonymous visitors get no direct table access at all.
revoke all on public.tickets from anon;

-- 4. Search: run as the caller (security invoker) so RLS applies, filter explicitly
--    by auth.uid(), limit the query length, and escape LIKE wildcards in user input.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select t.*
  from public.tickets t
  where t.user_id = (select auth.uid())
    and char_length(coalesce(q, '')) <= 100
    and t.subject ilike
      '%' || replace(replace(replace(coalesce(q, ''), '\', '\\'), '%', '\%'), '_', '\_') || '%'
  order by t.created_at desc
$$;

-- 5. Delete: security invoker plus an explicit ownership check. Deleting someone
--    else's ticket and deleting a nonexistent ticket return the same error, so IDs
--    cannot be probed.
create or replace function public.delete_ticket(ticket_id uuid)
returns void
language plpgsql
security invoker
set search_path = ''
as $$
begin
  delete from public.tickets
  where id = ticket_id
    and user_id = (select auth.uid());
  if not found then
    raise exception 'ticket_not_found' using errcode = 'P0002';
  end if;
end;
$$;

-- 6. Rate limiting: at most 5 tickets per minute and 30 per hour for each user.
--    Enforced in the database, so it cannot be bypassed from the browser.
--    The advisory lock prevents parallel inserts from slipping past the count.
create or replace function public.enforce_ticket_rate_limit()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
declare
  last_minute int;
  last_hour int;
begin
  perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));

  select
    count(*) filter (where created_at > now() - interval '1 minute'),
    count(*)
  into last_minute, last_hour
  from public.tickets
  where user_id = new.user_id
    and created_at > now() - interval '1 hour';

  if last_minute >= 5 or last_hour >= 30 then
    raise exception 'rate_limited' using errcode = 'P0001';
  end if;
  return new;
end;
$$;

drop trigger if exists tickets_rate_limit on public.tickets;
create trigger tickets_rate_limit
  before insert on public.tickets
  for each row execute function public.enforce_ticket_rate_limit();

-- 7. Function privileges: only signed-in users may call the RPCs. The trigger
--    function is not callable by clients at all.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
revoke execute on function public.enforce_ticket_rate_limit() from public, anon, authenticated;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
