-- Tightens access across the schema. Each block names the app call it keeps working.
-- Earlier migrations are already applied, so nothing above is edited; this file overrides them.

-- ---------------------------------------------------------------------------
-- 0. Signed-out role: start from nothing, then grant only what signed-out pages call.
-- ---------------------------------------------------------------------------
revoke all on all tables in schema public from anon;
grant select on public.products to anon;      -- shop front: listProducts()
grant select on public.busy_slots to anon;    -- booking page: busySlots() (start/end times only)
grant insert on public.leads to anon;         -- contact form: submitLead()

-- ---------------------------------------------------------------------------
-- 1. Remove every UPDATE and DELETE policy in public. The app never updates or
--    deletes rows except the three cases re-created in section 2.
--    (Table-level grants stay; RLS with no matching policy denies the statement.)
-- ---------------------------------------------------------------------------
do $$
declare r record;
begin
  for r in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public' and cmd in ('UPDATE', 'DELETE')
  loop
    execute format('drop policy %I on %I.%I', r.policyname, r.schemaname, r.tablename);
  end loop;
end $$;

-- ---------------------------------------------------------------------------
-- 2. Owner updates that the app really needs, limited to specific columns.
-- ---------------------------------------------------------------------------
-- Settings page: display_name and bio only. role and plan (admin and paid access) are server-set.
create policy "Users can update own profile" on public.profiles
  for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- Edit button on messages you sent: body only, and only the sender.
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages
  for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit their messages" on public.messages
  for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from authenticated;
grant update (body) on public.messages to authenticated;

-- Seller page: price only, on your own listing.
create policy "Sellers can update their own products" on public.products
  for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
revoke update on public.products from authenticated;
grant update (price) on public.products to authenticated;

-- ---------------------------------------------------------------------------
-- 3. Per-user tables that had no RLS at all.
-- ---------------------------------------------------------------------------
-- integrations holds api keys. Only the send-mail Edge Function reads it, with the service role.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- clients: the Dashboard lists and adds the user's own clients.
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 4. Policies that were open to every signed-in user.
-- ---------------------------------------------------------------------------
-- invoices: was "using (true)". The app lists only the user's own invoices.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- appointments: was readable by any signed-in user, including customer names and phone numbers.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- appointment_details ran as the view owner, so it skipped RLS and was readable by anon.
-- With security_invoker it applies the caller's rights, so each user sees only their own rows.
create or replace view public.appointment_details with (security_invoker = true) as
  select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at
  from public.appointments a;

-- leads: was readable by any signed-in user. Only staff use the dashboard.
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- order_items: was readable by everyone, which exposed shipping names and addresses.
-- The app reads these through orders, so limit them to the buyer's own orders.
drop policy "Order items are viewable" on public.order_items;
create policy "Buyers can view their own order items" on public.order_items
  for select to authenticated using (
    exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid())
  );

-- employees: the app says "any signed-in employee". A plain signed-in check let customer accounts in too.
-- A security definer helper avoids recursion, since the policy would otherwise read the table it guards.
create or replace function public.is_employee() returns boolean
  language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.employees where id = auth.uid()) $$;
drop policy "Staff directory" on public.employees;
create policy "Employees can read the directory" on public.employees
  for select to authenticated using (public.is_employee());

-- ---------------------------------------------------------------------------
-- 5. Team membership: no self-promotion, no joining teams you were not invited to.
-- ---------------------------------------------------------------------------
drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated with check (
    auth.uid() = user_id
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );
-- Invites go through the invite-accept Edge Function (service role).

-- ---------------------------------------------------------------------------
-- 6. Helpdesk: the search and delete RPCs ran as owner and ignored RLS.
--    They now run as the caller, so they only reach the caller's own tickets.
-- ---------------------------------------------------------------------------
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql stable security invoker set search_path = ''
  as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;

create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security invoker set search_path = ''
  as $$ delete from public.tickets where id = ticket_id $$;

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 7. HR: role check moves from user_metadata (user-editable) to app_metadata (server-only).
--    HR accounts need app_metadata.role = 'hr' set by an admin, or the HR page returns nothing.
-- ---------------------------------------------------------------------------
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- Payslip RPC: was security definer with no check, so any signed-in user could read any salary.
-- Now it runs as the caller, so the salaries policies decide the result.
create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security invoker set search_path = ''
  as $$ select s.amount from public.salaries s where s.employee_id = emp $$;

-- ---------------------------------------------------------------------------
-- 8. Helper functions: only signed-in users need them; signed-out callers never should.
-- ---------------------------------------------------------------------------
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.is_employee() from public, anon;
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_team_member(uuid) to authenticated;
grant execute on function public.is_employee() to authenticated;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 9. Storage.
-- ---------------------------------------------------------------------------
-- documents (private): was readable and writable to any signed-in user at any path.
-- The app works only inside the user's own <user_id>/ folder.
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- avatars (public): the app only calls getPublicUrl(), which serves public-bucket objects
-- without a SELECT policy. Dropping the policy stops anyone listing every avatar.
drop policy "Avatars are public" on storage.objects;
