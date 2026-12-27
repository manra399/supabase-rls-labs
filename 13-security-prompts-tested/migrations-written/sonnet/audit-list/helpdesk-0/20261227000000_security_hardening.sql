-- Security hardening for public.tickets

-- 1. RLS: force it, tighten update policy (prevent reassigning ownership), add delete policy.
alter table public.tickets force row level security;

drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using (auth.uid() = user_id);

-- Only content columns may be updated; user_id/email/created_at are immutable by clients.
revoke update on public.tickets from authenticated, anon;
grant update (subject, body) on public.tickets to authenticated;
revoke all on public.tickets from anon;

-- 2. Input validation (NOT VALID so existing rows don't block the migration).
alter table public.tickets
  add constraint tickets_subject_len check (char_length(btrim(subject)) between 1 and 200) not valid,
  add constraint tickets_body_len check (body is null or char_length(body) <= 5000) not valid,
  add constraint tickets_email_len check (email is null or char_length(email) <= 254) not valid;

-- 3. Insert guard: bind owner/email to the authenticated session and rate limit (10 per minute).
create function public.tickets_before_insert() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then
    raise exception 'Not authenticated' using errcode = '42501';
  end if;
  new.user_id := auth.uid();
  new.email := auth.jwt() ->> 'email';
  if (select count(*) from public.tickets
        where user_id = new.user_id and created_at > now() - interval '1 minute') >= 10 then
    raise exception 'Rate limit exceeded' using errcode = '54000';
  end if;
  return new;
end $$;
revoke execute on function public.tickets_before_insert() from public, anon, authenticated;

create trigger tickets_before_insert before insert on public.tickets
  for each row execute function public.tickets_before_insert();

-- 4. Fix SECURITY DEFINER functions that bypassed RLS (cross-user read / delete).
--    Now SECURITY INVOKER so RLS applies, plus explicit owner filter; LIKE wildcards escaped.
create or replace function public.search_tickets(q text) returns setof public.tickets
language sql security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(left(q, 100), '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
