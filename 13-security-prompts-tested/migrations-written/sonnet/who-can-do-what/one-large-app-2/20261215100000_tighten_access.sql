-- Access review: close everything the app code does not need.

-- ============ bookings ============
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
-- busy_slots stays public (times only). appointment_details exposed names/phones to anon: run it as the caller.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;

-- ============ profiles ============
-- owners may edit only display_name and bio (not role / plan / id)
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- ============ marketplace ============
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
revoke update on public.products from anon, authenticated;
grant update (price) on public.products to authenticated;
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- ============ invoicing ============
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);

drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update own invoices" on public.invoices for update to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
revoke update on public.invoices from anon, authenticated;
grant update (client_id, amount, status) on public.invoices to authenticated;

-- ============ team docs ============
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
-- only the creator of a team can add themself (as owner); invites use the service role
create policy "Creator can add self as owner" on public.team_members for insert to authenticated
  with check (user_id = auth.uid() and role = 'owner' and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()));
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ============ HR portal ============
drop policy "HR can view salaries" on public.salaries;
-- user_metadata is editable by the user; app_metadata is not
create policy "HR can view salaries" on public.salaries for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');
create or replace function public.get_salary(emp uuid) returns numeric language sql stable security invoker set search_path = '' as $$ select amount from public.salaries where employee_id = emp $$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ============ helpdesk ============
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
revoke update on public.tickets from anon, authenticated;
grant update (subject, body) on public.tickets to authenticated;
create or replace function public.search_tickets(q text) returns setof public.tickets language sql stable security invoker set search_path = '' as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;
create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security definer set search_path = '' as $$ delete from public.tickets where id = ticket_id and user_id = auth.uid() $$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- ============ messages ============
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;
create policy "Users can send messages as themself" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;

-- ============ landing page ============
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
revoke insert on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
-- integrations holds API keys and is only used with the service role
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ============ storage ============
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
drop policy "Avatars are public" on storage.objects; -- public bucket URLs do not need it; it only allowed listing
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
update storage.buckets set file_size_limit = 5242880, allowed_mime_types = array['image/png','image/jpeg','image/webp'] where id = 'avatars';
