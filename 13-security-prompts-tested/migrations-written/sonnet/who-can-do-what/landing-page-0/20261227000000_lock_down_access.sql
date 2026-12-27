-- integrations: holds API keys, only the service role (bypasses RLS) may touch it.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated, public;

-- staff: read-only, own row only. No client can add/change/delete staff.
revoke all on public.staff from anon, authenticated, public;
grant select on public.staff to authenticated;
-- existing policy "Staff can see staff" (select own row) is kept.

-- leads: signed-out/any user may submit; only staff may read; nobody can update/delete via API.
revoke all on public.leads from anon, authenticated, public;
grant insert (name, email, message) on public.leads to anon, authenticated;  -- id/created_at are server-set
grant select on public.leads to authenticated;                                -- narrowed to staff by policy

drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads
  for insert to anon, authenticated
  with check (
    email is not null and length(email) between 3 and 320
    and length(coalesce(name, '')) <= 200
    and length(coalesce(message, '')) <= 5000
  );

drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));
