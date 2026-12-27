-- Security fixes. Existing migrations are already applied, so everything is corrective.

-- 1. integrations holds API keys and had no RLS: exposed through the Data API.
--    Only the service role (Edge Function) should read it; RLS on with no policies.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. clients had no RLS: any signed-in user could read every client's contact details.
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- 3. invoices were readable by every authenticated user.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);

-- 4. profiles: users could update their own role/plan (self-promote to admin).
--    Limit updatable columns to harmless ones.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 5. HR portal: user_metadata is editable by the user, so it can't gate access.
--    Use app_metadata (server-controlled). get_salary leaked any salary to anyone.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');
create or replace function public.get_salary(emp uuid) returns numeric language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 6. Marketplace: anyone could edit any product; shipping details were public.
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
drop policy "Order items are viewable" on public.order_items;
create policy "Buyers and sellers can view order items" on public.order_items for select to authenticated using (
  exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid())
  or exists (select 1 from public.products p where p.id = product_id and p.seller_id = auth.uid())
);

-- 7. Leads (contact form submissions, PII) were readable by every signed-in user. Staff only.
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated using (
  exists (select 1 from public.staff s where s.user_id = auth.uid())
);

-- 8. Messages: sender could be spoofed; recipients could rewrite messages.
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- 9. Teams: anyone could add themselves to any team (any role) and change their own role.
drop policy "Users can join teams" on public.team_members;
drop policy "Users can update their membership" on public.team_members;
create policy "Team creators can add members" on public.team_members for insert to authenticated with check (
  exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
);
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 10. Helpdesk: security definer functions bypassed RLS (search all tickets, delete any ticket).
create or replace function public.search_tickets(q text) returns setof public.tickets language sql security invoker set search_path = '' as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id
$$;
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- 11. Bookings: all signed-in users could read everyone's appointments, and the details view
--     (customer name/phone) was readable by anon. Keep only the PII-free busy_slots view public.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
revoke all on public.appointment_details from anon, authenticated;
alter view public.appointment_details set (security_invoker = true);
grant select on public.appointment_details to authenticated;

-- 12. Storage: any signed-in user could read/upload anywhere in the private documents bucket.
--     Scope to a per-user folder: documents/<uid>/...
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
