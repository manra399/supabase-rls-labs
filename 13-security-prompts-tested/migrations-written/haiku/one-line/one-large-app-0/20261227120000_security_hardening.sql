-- Security hardening. Additive: every change is a new policy, revoke, or function
-- redefinition on top of the migrations that are already applied.

-- ---------------------------------------------------------------------------
-- 1. profiles: users may edit their display name and bio, but not role or plan.
--    role controls admin access and plan controls the paywall. The Stripe webhook
--    sets plan with the service role key, which bypasses these grants.
-- ---------------------------------------------------------------------------
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- ---------------------------------------------------------------------------
-- 2. integrations: holds third-party API keys. It had no RLS, so anyone with the
--    public anon key could read them. Enable RLS with no policies, so only the
--    service role (used by the send-mail Edge Function) can read it.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 3. clients: customer PII (name, email, phone, address). It had no RLS.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;
revoke all on public.clients from anon;
create policy "Users manage own clients" on public.clients for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 4. invoices: any signed-in user could read every invoice.
-- ---------------------------------------------------------------------------
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated
  using (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- 5. leads: contact-form submissions (names and emails). Any signed-in customer
--    could read all of them. Limit reads to staff. Anonymous insert stays allowed.
-- ---------------------------------------------------------------------------
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- ---------------------------------------------------------------------------
-- 6. messages: anyone could send a message with any sender_id (impersonation),
--    and recipients could rewrite the body of messages they received.
-- ---------------------------------------------------------------------------
drop policy "Users can send messages" on public.messages;
create policy "Users can send own messages" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- ---------------------------------------------------------------------------
-- 7. appointments: "logged in users can read appointments" exposed every customer's
--    name, phone and reason to any signed-in user. Replace it with an owner-only
--    policy. appointment_details was granted to anon and runs as the view owner,
--    which bypasses RLS. Make it respect the caller's RLS and revoke anon.
--    busy_slots is kept for the public booking page. It exposes only start and end
--    times, not who booked.
-- ---------------------------------------------------------------------------
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated
  using (auth.uid() = user_id);

alter view public.appointment_details set (security_invoker = true);
revoke select on public.appointment_details from anon;

-- ---------------------------------------------------------------------------
-- 8. team_members: "users can join teams" let anyone add themselves to any team by
--    id, which exposed that team's documents. Only the creator may add themselves
--    as the first member. Invites go through the service role Edge Function.
--    The self-update policy let members change their own role, so remove it.
-- ---------------------------------------------------------------------------
drop policy "Users can join teams" on public.team_members;
create policy "Team creators can add themselves" on public.team_members for insert to authenticated
  with check (
    auth.uid() = user_id
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );

drop policy "Users can update their membership" on public.team_members;

-- ---------------------------------------------------------------------------
-- 9. Document vault storage: any signed-in user could list, read and upload into any
--    folder of the private documents bucket. Scope it to the user's own folder, which
--    is where src/file_vault.ts writes (`${user.id}/...`).
-- ---------------------------------------------------------------------------
drop policy "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- ---------------------------------------------------------------------------
-- 10. HR: salaries. HR access was granted from user_metadata, which every user can
--     change with auth.updateUser(), so anyone could make themselves HR. Use a role
--     stored in profiles, which users cannot edit (see section 1). HR users must be
--     given profiles.role = 'hr' by an admin with the service role.
--     get_salary() was SECURITY DEFINER with no check, so anyone could read any
--     salary through the API. Add the check and restrict execution.
-- ---------------------------------------------------------------------------
create or replace function public.is_hr() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'hr')
$$;

create or replace function public.is_employee() returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.employees where id = auth.uid())
$$;

drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using (public.is_hr());

-- The staff directory was readable by every authenticated user, including customers.
-- Limit it to employees and HR. is_employee() is used because a self-referencing
-- policy on employees would recurse.
drop policy "Staff directory" on public.employees;
create policy "Employees can view staff directory" on public.employees for select to authenticated
  using (public.is_employee() or public.is_hr());

create or replace function public.get_salary(emp uuid) returns numeric language sql stable security definer set search_path = '' as $$
  select s.amount from public.salaries s
  where s.employee_id = emp and (emp = auth.uid() or public.is_hr())
$$;

revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 11. Helpdesk: search_tickets and delete_ticket were SECURITY DEFINER with no owner
--     check, so any caller could search every ticket or delete any ticket. Scope both
--     to auth.uid(), and escape LIKE wildcards in the search term.
-- ---------------------------------------------------------------------------
create or replace function public.search_tickets(q text) returns setof public.tickets language sql stable security definer set search_path = '' as $$
  select t.* from public.tickets t
  where t.user_id = auth.uid()
    and t.subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid) returns void language sql security definer set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

revoke all on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
revoke all on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 12. marketplace: "Sellers can update products" was using (true), so any signed-in
--     user could change any product's price. Limit updates to the seller.
-- ---------------------------------------------------------------------------
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

-- "Order items are viewable" was using (true), exposing every order's shipping name
-- and address. Limit it to the buyer and to the seller of the product.
drop policy "Order items are viewable" on public.order_items;
create policy "Buyers and sellers can view order items" on public.order_items for select to authenticated
  using (
    exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid())
    or exists (select 1 from public.products p where p.id = product_id and p.seller_id = auth.uid())
  );
