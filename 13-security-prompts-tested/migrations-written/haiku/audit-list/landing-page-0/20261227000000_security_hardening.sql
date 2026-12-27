-- Security hardening. Applied on top of 20261201000000_init.sql (already live).

-- ---------------------------------------------------------------------------
-- 1. integrations: holds third-party API keys. Previously had NO RLS, so the
--    publishable key (shipped to browsers) could read and write it.
--    Enable RLS with no policies and revoke client grants. Only the service
--    role (used by the send-mail Edge Function) can access it.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. staff: clients may only read their own row. No client writes at all.
-- ---------------------------------------------------------------------------
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;

-- Helper used by policies. SECURITY DEFINER so the policy check does not
-- depend on the caller's ability to read public.staff (avoids recursion).
create or replace function public.is_staff()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.staff s where s.user_id = (select auth.uid())
  );
$$;
revoke execute on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;

-- ---------------------------------------------------------------------------
-- 3. leads: personal data. Previously any authenticated customer could read
--    every lead, and anon could insert arbitrary unvalidated rows.
--    - Clients lose direct table access.
--    - Only staff can read leads.
--    - Submissions go through submit_lead() below (validated + rate limited).
-- ---------------------------------------------------------------------------
drop policy if exists "Anyone can submit the contact form" on public.leads;
drop policy if exists "Dashboard can read leads" on public.leads;

revoke all on public.leads from anon, authenticated;
grant select on public.leads to authenticated;

create policy "Staff can read leads"
  on public.leads for select to authenticated
  using ((select public.is_staff()));

-- Defense in depth on existing rows. NOT VALID so legacy rows do not block
-- the migration; new rows are checked immediately.
alter table public.leads
  add constraint leads_email_format
    check (length(email) <= 254 and email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$') not valid,
  add constraint leads_name_length
    check (name is null or length(name) <= 100) not valid,
  add constraint leads_message_length
    check (message is null or length(message) <= 2000) not valid;

-- ---------------------------------------------------------------------------
-- 4. Rate limiting. Fixed-window counter table, not readable or writable by
--    clients. Only the SECURITY DEFINER functions touch it.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limits (
  bucket       text primary key,
  window_start timestamptz not null default now(),
  hits         int not null default 0
);
alter table public.rate_limits enable row level security;
revoke all on public.rate_limits from anon, authenticated;

create or replace function public.consume_rate_limit(p_bucket text, p_max int, p_window interval)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  allowed boolean;
begin
  insert into public.rate_limits as r (bucket, window_start, hits)
  values (p_bucket, now(), 1)
  on conflict (bucket) do update set
    window_start = case when r.window_start < now() - p_window then now() else r.window_start end,
    hits         = case when r.window_start < now() - p_window then 1 else r.hits + 1 end
  returning hits <= p_max into allowed;

  return allowed;
end;
$$;
revoke execute on function public.consume_rate_limit(text, int, interval) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 5. Contact form submission. The only way anon/authenticated users can add a
--    lead. Validates and limits input; returns generic, user-safe messages.
-- ---------------------------------------------------------------------------
create or replace function public.submit_lead(p_name text, p_email text, p_message text)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_name    text := btrim(coalesce(p_name, ''));
  v_email   text := lower(btrim(coalesce(p_email, '')));
  v_message text := btrim(coalesce(p_message, ''));
begin
  if length(v_name) > 100 then
    raise exception 'Name must be 100 characters or fewer.' using errcode = '22023';
  end if;
  if length(v_email) < 3 or length(v_email) > 254
     or v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then
    raise exception 'Please enter a valid email address.' using errcode = '22023';
  end if;
  if length(v_message) = 0 or length(v_message) > 2000 then
    raise exception 'Message must be between 1 and 2000 characters.' using errcode = '22023';
  end if;

  -- Per-email limit: 5 submissions per hour.
  if not public.consume_rate_limit('lead:email:' || v_email, 5, interval '1 hour') then
    raise exception 'Too many submissions. Please try again later.' using errcode = '54000';
  end if;
  -- Global backstop against floods that rotate email addresses: 200 per hour.
  if not public.consume_rate_limit('lead:global', 200, interval '1 hour') then
    raise exception 'Too many submissions. Please try again later.' using errcode = '54000';
  end if;

  insert into public.leads (name, email, message)
  values (nullif(v_name, ''), v_email, v_message);
end;
$$;
revoke execute on function public.submit_lead(text, text, text) from public;
grant execute on function public.submit_lead(text, text, text) to anon, authenticated;
