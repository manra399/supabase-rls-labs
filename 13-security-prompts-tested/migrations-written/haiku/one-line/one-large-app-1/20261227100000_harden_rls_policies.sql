-- Security hardening: tables without RLS, over-broad policies, and privilege escalation.
-- Existing migrations are already applied, so every change is made here as a new migration.

-- 1. Tables with no RLS at all (anyone holding the public anon key could read and write them)

-- clients: was created without RLS. Owner-only access, matching the invoicing app code.
alter table public.clients enable row level security;
revoke all on public.clients from anon;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- integrations stores third-party API keys. No client role should ever read it.
-- Only the service role (which bypasses RLS) reads it, from the send-mail Edge Function.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. Privilege escalation: users could set their own role ('admin') and plan ('pro')
-- Column-level grant: members may edit only display_name and bio.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 3. Invoices: every signed-in user could read every invoice
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);

-- 4. Marketplace: any signed-in user could edit any product, and read every order's shipping details
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

drop policy "Order items are viewable" on public.order_items;
create policy "Buyers and sellers can view order items" on public.order_items for select to authenticated
  using (
    exists (select 1 from public.orders o where o.id = order_items.order_id and o.user_id = auth.uid())
    or exists (select 1 from public.products p where p.id = order_items.product_id and p.seller_id = auth.uid())
  );

-- 5. Messages: anyone could send as any sender, and recipients could rewrite messages they received
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- 6. Teams: anyone could join any team as any role, and could move their membership row to another team
drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_members.team_id and t.created_by = auth.uid())
  );

drop policy "Users can update their membership" on public.team_members;

-- 7. HR: directory visible to customers, and HR role read from user_metadata (users can set that themselves)
-- is_employee() is SECURITY DEFINER so the policy does not recurse into employees' own RLS.
create function public.is_employee() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.employees where id = auth.uid())
$$;

drop policy "Staff directory" on public.employees;
create policy "Employees can view the directory" on public.employees for select to authenticated
  using (public.is_employee());

-- HR role must now come from app_metadata, which only the service role can write.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 8. Document vault: every signed-in user could list and upload into any user's folder
drop policy "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- 9. Leads: every signed-in customer could read every contact-form submission
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- 10. Bookings: every signed-in user could read every customer's name, phone and reason
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated
  using (auth.uid() = user_id);

-- The view runs with the caller's permissions, so the appointments RLS applies.
-- busy_slots stays public on purpose: it exposes only start and end times.
alter view public.appointment_details set (security_invoker = true);
revoke select on public.appointment_details from anon;

-- 11. Helpdesk: users could not delete their own tickets (the delete RPC needs this policy)
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using (auth.uid() = user_id);
