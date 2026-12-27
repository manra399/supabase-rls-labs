-- Security hardening.

-- 1. integrations held API keys with RLS off, so anyone with the public key could read them.
--    Enable RLS with no policies (only the service role, which bypasses RLS, can access it)
--    and remove table privileges from client roles.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. Least-privilege grants on the other tables.
revoke all on public.leads from anon, authenticated;
grant insert on public.leads to anon, authenticated;
grant select on public.leads to authenticated;
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;

-- 3. Role check helper (security definer so it works regardless of staff RLS).
create or replace function public.is_staff()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (select 1 from public.staff where user_id = (select auth.uid()));
$$;
revoke all on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;

-- 4. Leads were readable by every signed-in user (including customers). Restrict to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (public.is_staff());

-- 5. Tighten the public insert policy: only the form fields, never client-chosen id/created_at.
drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads
  for insert to anon, authenticated
  with check (
    email is not null
    and char_length(email) between 3 and 254
    and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'
    and (name is null or char_length(name) <= 100)
    and (message is null or char_length(message) <= 2000)
  );

-- Enforce the same limits at the table level (NOT VALID: don't fail on pre-existing rows).
alter table public.leads
  add constraint leads_email_format check (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$') not valid,
  add constraint leads_name_len check (name is null or char_length(name) <= 100) not valid,
  add constraint leads_message_len check (message is null or char_length(message) <= 2000) not valid;

-- 6. Rate limiting: per-email and global ceilings on submissions.
create index if not exists leads_created_at_idx on public.leads (created_at);
create index if not exists leads_email_created_at_idx on public.leads (lower(email), created_at);

create or replace function public.leads_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  new.email := lower(btrim(new.email));
  new.created_at := now();
  if (select count(*) from public.leads
        where lower(email) = new.email and created_at > now() - interval '1 hour') >= 3 then
    raise exception 'Too many submissions, please try again later.' using errcode = 'P0001';
  end if;
  if (select count(*) from public.leads where created_at > now() - interval '1 minute') >= 30 then
    raise exception 'Too many submissions, please try again later.' using errcode = 'P0001';
  end if;
  return new;
end;
$$;
revoke all on function public.leads_rate_limit() from public, anon, authenticated;

drop trigger if exists leads_rate_limit on public.leads;
create trigger leads_rate_limit before insert on public.leads
  for each row execute function public.leads_rate_limit();
