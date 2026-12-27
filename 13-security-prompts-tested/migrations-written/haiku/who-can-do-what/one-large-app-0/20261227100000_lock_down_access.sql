-- Tighten access to what the app actually calls.
-- Existing migrations are already applied; this file only changes access.

-- ---------------------------------------------------------------------------
-- 1. Start from nothing for anon and authenticated.
--    Supabase grants every privilege on public tables by default, including
--    TRUNCATE (which RLS does not stop). Re-grant only what the app uses below.
-- ---------------------------------------------------------------------------
revoke all on all tables in schema public from anon, authenticated;

-- Per-user tables (*_entries, *_settings): the app lists own rows and inserts own rows.
-- It never updates or deletes them, so those privileges and policies are removed.
do $$
declare
  t record;
begin
  for t in
    select tablename from pg_tables
    where schemaname = 'public'
      and (tablename like '%\_entries' or tablename like '%\_settings')
  loop
    execute format('grant select, insert on public.%I to authenticated', t.tablename);
  end loop;
end $$;

do $$
declare
  p record;
begin
  for p in
    select schemaname, tablename, policyname from pg_policies
    where schemaname = 'public'
      and cmd in ('UPDATE', 'DELETE')
      and (tablename like '%\_entries' or tablename like '%\_settings')
  loop
    execute format('drop policy %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;
end $$;

-- Other grants the app needs (each one is paired with a policy below or with RLS on the table).
grant select, insert on public.tickets, public.appointments to authenticated;
grant delete on public.tickets to authenticated;
grant select on public.appointment_details, public.orders, public.order_items to authenticated;
grant select, insert on public.clients, public.invoices to authenticated;
grant select, insert on public.teams, public.team_members to authenticated;
grant select on public.documents to authenticated;
grant select on public.staff, public.employees, public.salaries to authenticated;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;   -- not role or plan
grant select, insert on public.messages to authenticated;
grant update (body) on public.messages to authenticated;               -- only the body can change
grant select on public.products to anon, authenticated;                 -- public shop front
grant update (price) on public.products to authenticated;               -- seller changes price only
grant select on public.busy_slots to anon, authenticated;               -- times only, no names
grant insert on public.leads to anon, authenticated;                    -- contact form
grant select on public.leads to authenticated;                          -- staff dashboard (RLS limits it)
-- integrations: no grants. Only the service role (Edge Functions) reads it.

-- ---------------------------------------------------------------------------
-- 2. Tables with no RLS at all.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;
alter table public.integrations enable row level security;  -- no policies: api_key is service-role only

create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 3. Invoices: owner only. A new invoice may only point at one of your own clients.
-- ---------------------------------------------------------------------------
drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;

create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

-- ---------------------------------------------------------------------------
-- 4. Messages: anyone may send as themselves; only the sender may edit the body.
-- ---------------------------------------------------------------------------
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;

create policy "Users can send messages as themselves" on public.messages
  for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages
  for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- ---------------------------------------------------------------------------
-- 5. Marketplace.
-- ---------------------------------------------------------------------------
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders" on public.order_items
  for select to authenticated using (exists (
    select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- 6. Bookings: own appointments only. busy_slots (times only) stays public.
-- ---------------------------------------------------------------------------
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- appointment_details ran as the view owner and skipped RLS, exposing every
-- customer's name and phone. Run it as the caller so the appointments policy applies.
alter view public.appointment_details set (security_invoker = true);

-- ---------------------------------------------------------------------------
-- 7. Help desk: own tickets; delete allowed for own tickets only; no edits.
-- ---------------------------------------------------------------------------
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- These two were security definer with no owner check, so anyone (even anon)
-- could read or delete any ticket. As invoker, RLS limits them to the caller's rows.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$ delete from public.tickets where id = ticket_id $$;

-- ---------------------------------------------------------------------------
-- 8. Landing page: only staff can read leads.
-- ---------------------------------------------------------------------------
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (exists (
    select 1 from public.staff s where s.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- 9. Team docs: a user may add themselves to a team only as its owner, and only
--    to a team they created. Other members come from the invite Edge Function
--    (service role). Membership changes are not needed by the app.
-- ---------------------------------------------------------------------------
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated with check (
    auth.uid() = user_id
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );

-- ---------------------------------------------------------------------------
-- 10. HR portal.
--     Staff directory: employees only (not every signed-in account).
--     HR access: was read from user_metadata, which users can set themselves.
--     It now reads profiles.role, which only the service role or SQL can change.
-- ---------------------------------------------------------------------------
create or replace function public.is_employee()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$ select exists (select 1 from public.employees where id = auth.uid()) $$;

drop policy "Staff directory" on public.employees;
create policy "Employees can view the directory" on public.employees
  for select to authenticated using (public.is_employee());

drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using (exists (
    select 1 from public.profiles p where p.id = auth.uid() and p.role = 'hr'));

-- get_salary ran as definer with no check, so anyone could read any salary.
-- As invoker, the salaries policies limit it to the caller's own row (or HR).
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
stable
security invoker
set search_path = ''
as $$ select amount from public.salaries where employee_id = emp $$;

-- ---------------------------------------------------------------------------
-- 11. Storage.
--     documents (private): each user sees and uploads only in their own folder.
--     avatars (public bucket): public URLs still work without a SELECT policy.
--     Dropping that policy only stops listing of the bucket through the API.
-- ---------------------------------------------------------------------------
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
drop policy "Avatars are public" on storage.objects;

create policy "Users can view own documents" on storage.objects
  for select to authenticated using (
    bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated with check (
    bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- ---------------------------------------------------------------------------
-- 12. Functions: callable only by signed-in users, and only where the app calls them.
-- ---------------------------------------------------------------------------
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.is_employee() from public, anon;
revoke execute on function public.get_salary(uuid) from public, anon;
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;

grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_team_member(uuid) to authenticated;
grant execute on function public.is_employee() to authenticated;
grant execute on function public.get_salary(uuid) to authenticated;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
