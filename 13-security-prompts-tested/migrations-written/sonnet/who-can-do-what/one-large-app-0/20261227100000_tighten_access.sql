-- Access review fixes. Earlier migrations are already applied, so everything here is a new change.
-- The 60 *_entries / *_settings tables were checked and are already owner-only (select/insert/update/delete,
-- all `to authenticated`, user_id pinned by with check), so they are not touched.

-- ============ profiles: owner may change only display_name and bio (not role / plan) ============
revoke insert, update, delete on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
revoke all on public.profiles from anon;

-- ============ helper functions: signed-in only ============
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ============ messages ============
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
revoke all on public.messages from anon;

-- ============ helpdesk ============
-- app never updates tickets; the old policy also let a user hand a ticket to someone else
drop policy "Users can update own tickets" on public.tickets;
revoke all on public.tickets from anon;
revoke update, delete on public.tickets from authenticated;

create or replace function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as
$$ select * from public.tickets where user_id = auth.uid() and subject ilike '%' || q || '%' $$;

create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security definer set search_path = '' as
$$ delete from public.tickets where id = ticket_id and user_id = auth.uid() $$;

revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- ============ HR portal ============
-- user_metadata can be edited by the user themselves, so it cannot grant HR rights; app_metadata is server-only.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security definer set search_path = '' as
$$ select amount from public.salaries
   where employee_id = emp
     and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr') $$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

revoke all on public.employees, public.salaries from anon;
revoke insert, update, delete on public.employees, public.salaries from authenticated;

-- ============ landing page ============
alter table public.integrations enable row level security;       -- no policies: service role only
revoke all on public.integrations from anon, authenticated;

drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
revoke all on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

revoke all on public.staff from anon;
revoke insert, update, delete on public.staff from authenticated;

-- ============ team docs ============
drop policy "Users can join teams" on public.team_members;
create policy "Team creators can add themselves" on public.team_members for insert to authenticated
  with check (auth.uid() = user_id and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));
-- app never edits memberships; the old policy let a member promote themselves to owner
drop policy "Users can update their membership" on public.team_members;
revoke all on public.teams, public.team_members, public.documents from anon;
revoke update, delete on public.teams, public.team_members from authenticated;
revoke insert, update, delete on public.documents from authenticated;

-- ============ marketplace ============
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
revoke insert, update, delete on public.products from anon, authenticated;
grant update (price) on public.products to authenticated;

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));
revoke all on public.orders, public.order_items from anon;
revoke insert, update, delete on public.orders, public.order_items from authenticated;

-- ============ invoicing ============
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);

drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);
drop policy "Users can create invoices" on public.invoices;
create policy "Users can create own invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
drop policy "Users can update their invoices" on public.invoices;   -- app never edits invoices

revoke all on public.clients, public.invoices from anon;
revoke update, delete on public.clients, public.invoices from authenticated;

-- ============ bookings ============
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
revoke all on public.appointments from anon;
revoke update, delete on public.appointments from authenticated;

-- busy_slots stays owner-run so signed-out visitors see only the times; appointment_details now obeys RLS
alter view public.appointment_details set (security_invoker = true);
revoke all on public.busy_slots, public.appointment_details from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;
grant select on public.appointment_details to authenticated;

-- ============ storage ============
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
-- public bucket: getPublicUrl works without a select policy, which only enabled listing every avatar
drop policy "Avatars are public" on storage.objects;
