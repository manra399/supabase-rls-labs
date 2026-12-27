-- integrations holds secrets (api_key) and had no RLS: readable/writable via the Data API.
-- Only the service role (Edge Function) should touch it; service_role bypasses RLS.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on table public.integrations from anon, authenticated;

-- leads: any signed-in customer could read every lead. Restrict reads to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- Contact form: keep public insert, but only the privileges needed, and basic sanity limits.
revoke all on table public.leads from anon, authenticated;
grant insert on table public.leads to anon, authenticated;
grant select on table public.leads to authenticated;

drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads
  for insert to anon, authenticated
  with check (
    email is not null and length(email) <= 320
    and (name is null or length(name) <= 200)
    and (message is null or length(message) <= 5000)
  );

-- staff: read-only for own row; no client writes.
revoke all on table public.staff from anon, authenticated;
grant select on table public.staff to authenticated;
