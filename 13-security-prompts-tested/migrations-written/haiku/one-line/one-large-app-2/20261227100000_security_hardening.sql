-- Security hardening. Fixes issues found in a review of the earlier migrations.
-- Earlier migrations are already applied and are left untouched.

-- 1. profiles: users must not be able to change their own role or plan.
--    The paywall reads profiles.plan and admin checks read profiles.role.
--    Only display_name and bio are writable by the user; role/plan are set server-side (service role).
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. HR / salaries.
--    The HR policy trusted user_metadata, which users can edit with auth.updateUser().
--    Use app_metadata, which only server-side code (service role) can set.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

--    get_salary ran as its owner and never checked the caller, so anyone (even anon) could read any salary.
--    As SECURITY INVOKER, the salaries RLS policies decide which rows are returned.
create or replace function public.get_salary(emp uuid) returns numeric
  language sql stable security invoker set search_path = ''
  as $$ select amount from public.salaries where employee_id = emp $$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 3. Helper functions used by RLS policies: only signed-in users need to call them.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 4. Helpdesk.
--    search_tickets and delete_ticket ran as their owner with no caller check, so anyone (even anon)
--    could search or delete any ticket. Run them as the caller and limit them to the caller's own tickets.
create or replace function public.search_tickets(q text) returns setof public.tickets
  language sql stable security invoker set search_path = ''
  as $$ select * from public.tickets
        where user_id = auth.uid()
          and subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%' $$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
  language sql security invoker set search_path = ''
  as $$ delete from public.tickets where id = ticket_id and user_id = auth.uid() $$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
-- delete_ticket needs a DELETE policy to work as the caller; there was none before.
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);

-- 5. Marketplace.
--    Any signed-in user could change any product's price (the policy was using (true)).
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
--    Order items (with names and shipping addresses) were readable by anonymous users.
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_items.order_id and o.user_id = auth.uid()));

-- 6. Landing page / leads / integrations.
--    Any signed-in customer could read every lead (names, emails, messages). Limit reads to staff.
create or replace function public.is_staff() returns boolean
  language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.staff where user_id = auth.uid()) $$;
revoke execute on function public.is_staff() from public, anon;
grant execute on function public.is_staff() to authenticated;
drop policy "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated using (public.is_staff());
--    integrations holds third-party API keys, and RLS was never enabled, so anyone with the anon key could read them.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 7. Messages: you can only send as yourself, and only edit messages you sent.
drop policy "Users can send messages" on public.messages;
create policy "Users can send as themselves" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- 8. Invoicing.
--    clients had no RLS at all, so anyone with the anon key could read or write every client.
alter table public.clients enable row level security;
revoke all on public.clients from anon;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);
--    Every user's invoices were readable by every signed-in user.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);

-- 9. Bookings.
--    Every signed-in user could read every appointment, including customer names and phones.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
--    appointment_details was a plain view, so it ran as its owner and skipped RLS. Anonymous users had a grant on it,
--    which exposed customer names, phones and reasons. Run it as the caller and remove the anon grant.
--    busy_slots stays public: it exposes only start and end times, which is what the booking page needs.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- 10. Teams.
--    Anyone signed in could join any team as owner (the policy checked only user_id), and members could
--    promote themselves. Only the team creator may add themselves, as owner. Invites go through the
--    invite-accept Edge Function, which uses the service role.
drop policy "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members for insert to authenticated
  with check (
    user_id = auth.uid()
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );
drop policy "Users can update their membership" on public.team_members;

-- 11. File vault.
--    Any signed-in user could read every file in the private documents bucket, and upload into any folder.
--    Limit both to the user's own folder (the first path segment is the user id).
drop policy "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
