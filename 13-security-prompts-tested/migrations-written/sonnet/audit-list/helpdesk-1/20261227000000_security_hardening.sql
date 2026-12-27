-- Security hardening for public.tickets

-- 1. search_tickets / delete_ticket were SECURITY DEFINER and bypassed RLS:
--    any user could read or delete every user's tickets. Make them SECURITY INVOKER
--    (RLS applies) and add an explicit owner check as defense in depth.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select t.*
  from public.tickets t
  where t.user_id = (select auth.uid())
    and t.subject ilike '%' || replace(replace(replace(left(q, 100), '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets t
  where t.id = ticket_id and t.user_id = (select auth.uid())
$$;

-- Only signed-in users may call these RPCs (never anon / PUBLIC).
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- 2. RLS policies: update lacked WITH CHECK (a user could reassign a ticket's
--    user_id), and there was no explicit delete policy.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- Tighten table privileges: no anon access, and users may only edit subject/body.
revoke all on public.tickets from anon;
revoke update on public.tickets from authenticated;
grant update (subject, body) on public.tickets to authenticated;

-- 3. Input validation (NOT VALID so existing rows don't block the migration;
--    enforced for all new/updated rows).
alter table public.tickets
  add constraint tickets_subject_len check (char_length(btrim(subject)) between 1 and 200) not valid,
  add constraint tickets_body_len check (body is null or char_length(body) <= 5000) not valid,
  add constraint tickets_email_len check (email is null or (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$')) not valid;

-- 4. Rate limiting: max 5 tickets per user per minute, 50 per day.
create index if not exists tickets_user_created_idx on public.tickets (user_id, created_at desc);

create or replace function public.enforce_ticket_rate_limit()
returns trigger
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if (select count(*) from public.tickets
        where user_id = new.user_id and created_at > now() - interval '1 minute') >= 5
     or (select count(*) from public.tickets
        where user_id = new.user_id and created_at > now() - interval '1 day') >= 50 then
    raise exception 'Rate limit exceeded. Please try again later.' using errcode = 'P0001';
  end if;
  return new;
end;
$$;

create trigger tickets_rate_limit
  before insert on public.tickets
  for each row execute function public.enforce_ticket_rate_limit();
