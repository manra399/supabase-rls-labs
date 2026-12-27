-- Security fixes found in review. Earlier migrations are already applied, so everything is corrective.

-- ===== bookings: appointments leaked every customer's name/phone to all signed-in users =====
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using ((select auth.uid()) = user_id);

-- busy_slots intentionally runs with the owner's rights so signed-out visitors can see taken times
-- (it exposes only start/end, no personal data). appointment_details must respect RLS and not be public.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- ===== invoicing: any user could read every invoice; clients had no RLS at all =====
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using ((select auth.uid()) = user_id);

alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using ((select auth.uid()) = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using ((select auth.uid()) = user_id);

-- ===== membership: users could set their own role/plan (privilege escalation / free paywall) =====
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ===== messages: spoofable sender, and recipients could rewrite messages =====
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated with check ((select auth.uid()) = sender_id);

drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;

-- ===== hr portal: user_metadata is user-editable; get_salary leaked any salary =====
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- Now SECURITY INVOKER so salaries RLS applies (own row, or HR via app_metadata).
create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security invoker set search_path = ''
  as $$ select amount from public.salaries where employee_id = emp $$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ===== marketplace: anyone could edit any product; order_items exposed shipping addresses =====
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid())));

-- ===== landing page: leads readable by every user; integrations (api keys) had no RLS =====
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

alter table public.integrations enable row level security;
-- No policies: only the service role (Edge Function) can access it.
revoke all on public.integrations from anon, authenticated;

-- ===== helpdesk: SECURITY DEFINER functions let anyone read/delete every ticket =====
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql stable security invoker set search_path = ''
  as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security invoker set search_path = ''
  as $$ delete from public.tickets where id = ticket_id $$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using ((select auth.uid()) = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- ===== team docs: anyone could join any team (even as admin) or promote themselves =====
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
-- Invitees are added by the invite-accept Edge Function (service role). Creators may add themselves to a team they created.
create policy "Creators can add themselves" on public.team_members
  for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = (select auth.uid()))
  );

revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ===== storage: any user could read/upload anywhere in the private documents bucket =====
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
