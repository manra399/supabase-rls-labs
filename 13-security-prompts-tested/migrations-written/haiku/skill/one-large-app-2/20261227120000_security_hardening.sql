-- Security hardening. Fixes gaps found in the review of the earlier migrations.
-- Each block is independent and idempotent where Postgres allows it.

-- =====================================================================
-- 1. Profiles: users must not be able to change their own role or plan.
--    Previously "Users can update own profile" let anyone set role='admin'
--    or plan='pro' on their own row. Only display_name and bio are editable.
--    (The Stripe webhook and admin tooling use the service role, which is unaffected.)
-- =====================================================================
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- =====================================================================
-- 2. Bookings
--    a) Any signed-in user could read every appointment (names, phones, reasons).
--    b) appointment_details ran as the view owner, so it bypassed RLS and was
--       readable by anon: every customer's name, phone and reason was public.
--    busy_slots stays owner-run on purpose: it only exposes starts_at / ends_at.
-- =====================================================================
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated
  using ((select auth.uid()) = user_id);

alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;

-- =====================================================================
-- 3. Invoicing
--    a) Every signed-in user could read every invoice.
--    b) clients had no RLS at all and was reachable through the Data API.
--    c) Invoices could reference another user's client.
-- =====================================================================
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy if exists "Users can create invoices" on public.invoices;
create policy "Users can create own invoices" on public.invoices
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = (select auth.uid())
    ))
  );

drop policy if exists "Users can update their invoices" on public.invoices;
create policy "Users can update own invoices" on public.invoices
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = (select auth.uid())
    ))
  );

alter table public.clients enable row level security;
revoke all on public.clients from anon;

create policy "Users can view own clients" on public.clients
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "Users can create own clients" on public.clients
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users can update own clients" on public.clients
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
create policy "Users can delete own clients" on public.clients
  for delete to authenticated using ((select auth.uid()) = user_id);

-- =====================================================================
-- 4. Teams
--    a) "Users can join teams" let anyone insert themselves into any team,
--       which gave them access to its documents.
--    b) "Users can update their membership" let members change their own
--       role or move their row to another team.
--    Team creation now goes through create_team(), which adds the owner row
--    itself. Invites are handled by an Edge Function with the service role.
-- =====================================================================
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

create or replace function public.create_team(team_name text)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_id uuid := gen_random_uuid();
begin
  if (select auth.uid()) is null then
    raise exception 'not authenticated';
  end if;
  insert into public.teams (id, name, created_by) values (new_id, team_name, (select auth.uid()));
  insert into public.team_members (team_id, user_id, role) values (new_id, (select auth.uid()), 'owner');
  return new_id;
end;
$$;

revoke all on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated, service_role;

-- =====================================================================
-- 5. Helpdesk
--    search_tickets and delete_ticket were SECURITY DEFINER with no ownership
--    check, so anyone (including anon) could read or delete any ticket.
--    They are now SECURITY INVOKER, so RLS applies, and users can delete their own tickets.
-- =====================================================================
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id
$$;

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using ((select auth.uid()) = user_id);

revoke all on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated, service_role;
revoke all on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated, service_role;

-- =====================================================================
-- 6. HR salaries
--    a) get_salary was SECURITY DEFINER with no check, so anyone could read any salary.
--    b) The HR policy read auth.jwt() -> 'user_metadata', which users can edit
--       themselves, so any user could set role='hr'. It now reads app_metadata,
--       which only the service role can write.
--       ACTION NEEDED: existing HR staff must get app_metadata.role = 'hr' set
--       by an admin (Auth admin API or dashboard) before they regain access.
-- =====================================================================
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((select (auth.jwt() -> 'app_metadata' ->> 'role')) = 'hr');

create or replace function public.get_salary(emp uuid)
returns numeric
language sql
stable
security invoker
set search_path = ''
as $$
  select amount from public.salaries where employee_id = emp
$$;

revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated, service_role;

-- =====================================================================
-- 7. Helper functions used inside policies: not callable by anon.
-- =====================================================================
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated, service_role;

revoke all on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated, service_role;

-- =====================================================================
-- 8. Marketplace
--    a) Any signed-in user could edit any product's price or title.
--    b) order_items was readable by everyone, including anon, which exposed
--       every buyer's shipping name and address.
-- =====================================================================
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

drop policy if exists "Order items are viewable" on public.order_items;
create policy "Buyers can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = (select auth.uid())
  ));

-- =====================================================================
-- 9. Messages
--    a) Anyone could insert a message with any sender_id (spoofed sender).
--    b) Either participant could rewrite any message, including the sender.
--    Only the sender can edit, and only the body column can change.
-- =====================================================================
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send own messages" on public.messages
  for insert to authenticated
  with check ((select auth.uid()) = sender_id);

drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

revoke update on public.messages from authenticated;
grant update (body) on public.messages to authenticated;

-- =====================================================================
-- 10. Landing page / staff
--     a) integrations stored API keys with RLS disabled and was reachable
--        through the Data API. Only the service role (send-mail function) should read it.
--     b) Any signed-in user could read every lead (names, emails, messages).
--        Only staff can now.
-- =====================================================================
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (
    select 1 from public.staff s where s.user_id = (select auth.uid())
  ));

-- =====================================================================
-- 11. File vault storage
--     Any signed-in user could list and download every file in the private
--     "documents" bucket, and upload into anyone's folder. Access is now
--     limited to the user's own top-level folder, which is the user's id.
-- =====================================================================
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
