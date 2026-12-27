-- Security fixes found in review. Forward-only; earlier migrations are already applied.

-- 1. Marketplace: any user could update any product; order items (with shipping addresses) were public.
drop policy "Sellers can update products" on public.products;
create policy "Sellers can insert own products" on public.products for insert to authenticated with check (auth.uid() = seller_id);
create policy "Sellers can update own products" on public.products for update to authenticated using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
create policy "Sellers can delete own products" on public.products for delete to authenticated using (auth.uid() = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = (select auth.uid())));

-- 2. Invoicing: every user could read every invoice; clients table had no RLS at all.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);

alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using ((select auth.uid()) = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using ((select auth.uid()) = user_id);

-- 3. Landing page: any signed-in user could read all leads; integrations (API keys) had no RLS.
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 4. Team docs: anyone could add themselves to any team, and members could edit their own role.
drop policy "Users can join teams" on public.team_members;
create policy "Team creators can add members" on public.team_members for insert to authenticated
  with check (exists (select 1 from public.teams t where t.id = team_id and t.created_by = (select auth.uid())));
drop policy "Users can update their membership" on public.team_members;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 5. HR portal: policy trusted user-editable user_metadata; get_salary bypassed RLS for everyone.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');
drop function public.get_salary(uuid);
create function public.get_salary(emp uuid) returns numeric language sql stable security invoker set search_path = ''
  as $$ select amount from public.salaries where employee_id = emp $$;

-- 6. Helpdesk: definer functions exposed/deleted other users' tickets; update lacked WITH CHECK.
create or replace function public.search_tickets(q text) returns setof public.tickets language sql security invoker set search_path = ''
  as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;
create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security invoker set search_path = ''
  as $$ delete from public.tickets where id = ticket_id $$;
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using ((select auth.uid()) = user_id);
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- 7. Membership: users could set their own role/plan (privilege escalation). Limit updatable columns.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 8. Bookings: all logged-in users could read all appointments; views leaked PII (incl. to anon).
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments for select to authenticated using ((select auth.uid()) = user_id);
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
revoke all on public.busy_slots from anon; -- busy_slots exposes only time ranges, no PII; signed-in users only

-- 9. Messages: senders could be spoofed; recipients could rewrite messages.
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated with check ((select auth.uid()) = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit messages" on public.messages for update to authenticated
  using ((select auth.uid()) = sender_id) with check ((select auth.uid()) = sender_id);

-- 10. Storage: any signed-in user could read/upload anywhere in the private documents bucket. Scope to own folder.
drop policy "Users can view documents" on storage.objects;
drop policy "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
