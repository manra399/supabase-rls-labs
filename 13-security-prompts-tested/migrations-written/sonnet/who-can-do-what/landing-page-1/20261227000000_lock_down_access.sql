-- integrations holds API keys: RLS was never enabled, so anon/authenticated could read it
-- through the API. Only the service role (bypasses RLS) needs it.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated;

-- leads: any signed-in customer could read every lead. Restrict to staff.
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- Contact form: keep public insert, but only the form columns, with sane validation.
drop policy "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated
  with check (
    length(email) between 3 and 320
    and length(coalesce(name, '')) <= 200
    and length(coalesce(message, '')) <= 5000
  );

-- Least-privilege table grants (RLS already blocks these, this is defence in depth).
revoke all on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;
