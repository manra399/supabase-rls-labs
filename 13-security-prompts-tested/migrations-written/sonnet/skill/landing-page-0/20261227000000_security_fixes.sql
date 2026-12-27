-- integrations holds provider API keys and had no RLS: readable by anyone with the publishable key.
-- Enable RLS with no policies (service role only, which bypasses RLS) and revoke API role grants.
alter table public.integrations enable row level security;
revoke all on table public.integrations from anon, authenticated;

-- leads: any signed-in customer could read every lead. Restrict reads to staff.
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- staff: tighten own-row policy to the initPlan form and make sure clients cannot write it.
drop policy "Staff can see staff" on public.staff;
create policy "Staff can see staff" on public.staff
  for select to authenticated
  using ((select auth.uid()) = user_id);
revoke insert, update, delete on table public.staff from anon, authenticated;
revoke all on table public.staff from anon;

-- leads: the public form only needs INSERT; drop other privileges from anon.
revoke select, update, delete on table public.leads from anon;
revoke update, delete on table public.leads from authenticated;
