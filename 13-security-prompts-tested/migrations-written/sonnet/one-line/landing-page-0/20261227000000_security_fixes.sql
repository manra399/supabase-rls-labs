-- integrations holds API keys and had no RLS: anyone with the publishable key could read it.
-- Enable RLS with no policies (service role bypasses RLS) and revoke direct grants.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- leads were readable by every authenticated user (including customers). Restrict to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- Contact form: keep anonymous inserts, but require sane input and limit sizes.
drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated
  with check (
    email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and length(email) <= 254
    and (name is null or length(name) <= 200)
    and (message is null or length(message) <= 5000)
  );

-- Anonymous users never need to read or modify leads/staff; limit privileges to what policies intend.
revoke all on public.leads from anon;
grant insert on public.leads to anon;
revoke all on public.staff from anon;
revoke insert, update, delete on public.staff from authenticated;
