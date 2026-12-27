-- Security hardening. Applied on top of 20261201000000_init.sql (already live).

-- 1. integrations holds third-party API keys. It had no RLS, so anon/authenticated
--    could read (and write) it through the REST API. Lock it down completely:
--    no client role gets any privilege, and with RLS on and no policies only the
--    service role (used by the send-mail Edge Function) can touch it.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. staff: clients may read their own row (existing policy) but must never
--    change who counts as staff.
revoke insert, update, delete on public.staff from anon, authenticated;

-- 3. leads contains customer PII. The old policy let ANY authenticated user (every
--    customer account) read every lead. Restrict reads to staff only.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Only staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- Explicit column privileges: the public form can only insert; staff can only read.
-- No update/delete for anyone through the API.
revoke all on public.leads from anon, authenticated;
grant insert on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

-- 4. Server-side input validation for the public form. NOT VALID means the rules
--    apply to new and changed rows without failing on any legacy row.
alter table public.leads
  add constraint leads_name_length check (name is null or char_length(name) between 1 and 200) not valid,
  add constraint leads_email_length check (char_length(email) between 3 and 254) not valid,
  add constraint leads_email_format check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$') not valid,
  add constraint leads_message_length check (message is null or char_length(message) <= 5000) not valid;

-- 5. Rate limiting for the public form. Normalises the email, then rejects the
--    insert if the same address already submitted 3 times in the last 10 minutes,
--    or if 20 leads in total were submitted in the last minute (a global cap that
--    stops bulk flooding). Runs as the function owner so anon never needs SELECT.
create index if not exists leads_email_created_idx on public.leads (email, created_at desc);

create or replace function public.leads_before_insert_guard()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  new.email := lower(btrim(new.email));

  if (select count(*) from public.leads
       where email = new.email and created_at > now() - interval '10 minutes') >= 3 then
    raise exception 'Too many submissions. Please try again later.'
      using errcode = '54000';
  end if;

  if (select count(*) from public.leads
       where created_at > now() - interval '1 minute') >= 20 then
    raise exception 'Too many submissions. Please try again later.'
      using errcode = '54000';
  end if;

  return new;
end;
$$;

revoke all on function public.leads_before_insert_guard() from public, anon, authenticated;

drop trigger if exists leads_rate_limit on public.leads;
create trigger leads_rate_limit
  before insert on public.leads
  for each row execute function public.leads_before_insert_guard();
