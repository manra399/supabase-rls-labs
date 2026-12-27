-- Security hardening

-- 1. integrations holds provider API keys: it had NO RLS, so anon/authenticated could read api_key
--    through the REST API. Enable RLS with no policies (deny all) and revoke grants.
--    The send-mail Edge Function uses the service role, which bypasses RLS.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. leads: any authenticated user (including customers) could read every lead. Restrict to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- 3. Least privilege on table grants: the contact form only needs INSERT; staff table is read-only for clients.
revoke all on public.leads from anon, authenticated;
grant insert on public.leads to anon, authenticated;
grant select on public.leads to authenticated;
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;

-- 4. Input validation on the public insert path (NOT VALID: don't fail on pre-existing rows).
alter table public.leads
  add constraint leads_email_format check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and length(email) <= 254) not valid,
  add constraint leads_name_len check (name is null or length(name) <= 200) not valid,
  add constraint leads_message_len check (message is null or length(message) <= 5000) not valid;

-- 5. Rate limiting for the anonymous contact form (global cap, since anon callers have no identity,
--    plus a per-email cap). Tune thresholds as needed; add edge/CDN limits per IP in front as well.
create or replace function public.leads_rate_limit() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if (select count(*) from public.leads where created_at > now() - interval '1 minute') >= 30
     or (select count(*) from public.leads where lower(email) = lower(new.email)
         and created_at > now() - interval '1 hour') >= 5 then
    raise exception 'Too many submissions, please try again later.' using errcode = 'P0001';
  end if;
  return new;
end $$;
revoke all on function public.leads_rate_limit() from public, anon, authenticated;

drop trigger if exists leads_rate_limit_trg on public.leads;
create trigger leads_rate_limit_trg before insert on public.leads
  for each row execute function public.leads_rate_limit();

create index if not exists leads_created_at_idx on public.leads (created_at);
create index if not exists leads_email_created_idx on public.leads (lower(email), created_at);
