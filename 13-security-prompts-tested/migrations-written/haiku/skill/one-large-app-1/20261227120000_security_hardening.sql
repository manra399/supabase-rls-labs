-- Security hardening: closes authorization gaps found in the security review.
-- Existing migrations are already applied, so every change is made here as a new migration.

-- 1. profiles: users could update their own row, including `role` (-> 'admin') and `plan`.
--    Limit authenticated users to the columns the app actually edits.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. Privileged helper functions in `public` were executable by anon (PUBLIC by default).
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- 3. Insecure SECURITY DEFINER RPCs: no ownership check, callable by anyone.
--    search_tickets() returned every user's tickets, delete_ticket() deleted any ticket,
--    get_salary() returned any employee's salary. The app now uses RLS-protected table queries.
drop function if exists public.search_tickets(text);
drop function if exists public.delete_ticket(uuid);
drop function if exists public.get_salary(uuid);

-- 4. tickets: updates had no WITH CHECK (user could reassign user_id); no delete policy existed.
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- 5. appointments: any logged-in user could read every customer's name, phone and reason,
--    and the appointment_details view (no security_invoker) bypassed RLS entirely, exposing it to anon.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments
  for select to authenticated
  using ((select auth.uid()) = user_id);

drop view if exists public.appointment_details;
create view public.appointment_details with (security_invoker = true) as
  select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at
  from public.appointments a;
grant select on public.appointment_details to authenticated;
-- busy_slots exposes only start/end times (no personal data), so it stays public by design.

-- 6. products: any authenticated user could update any product (price, seller_id).
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

-- 7. order_items: shipping names and addresses were readable by anyone, including anon.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Buyers can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = (select auth.uid())
  ));

-- 8. messages: anyone could send as any sender, and recipients could edit messages they received.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check ((select auth.uid()) = sender_id);

drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- 9. invoices: every authenticated user could read every invoice.
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- 10. salaries: HR check read user_metadata, which users can edit themselves.
--     HR access must now come from app_metadata, which only the service role can set.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 11. leads: any authenticated user could read every contact-form submission.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- 12. integrations holds third-party API keys in plaintext but had no RLS at all,
--     so anon could read it through the Data API. Lock it down; only the service role reads it.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 13. team_members: anyone could insert a row into any team (including as 'owner'),
--     and members could promote themselves by updating their own role.
--     Team creators add themselves as owner; owners manage members; invites use the service-role Edge Function.
create or replace function public.is_team_owner(t uuid) returns boolean
  language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = t and user_id = auth.uid() and role = 'owner')
$$;
revoke execute on function public.is_team_owner(uuid) from public, anon;
grant execute on function public.is_team_owner(uuid) to authenticated;

drop policy if exists "Users can join teams" on public.team_members;
create policy "Creators can add themselves as owner" on public.team_members
  for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = (select auth.uid()))
  );
create policy "Owners can add members" on public.team_members
  for insert to authenticated
  with check (public.is_team_owner(team_id));

drop policy if exists "Users can update their membership" on public.team_members;
create policy "Owners can update memberships" on public.team_members
  for update to authenticated
  using (public.is_team_owner(team_id))
  with check (public.is_team_owner(team_id));

create policy "Owners can remove members or members can leave" on public.team_members
  for delete to authenticated
  using (public.is_team_owner(team_id) or user_id = (select auth.uid()));

-- 14. documents bucket: every authenticated user could list and read every other user's files.
--     Restrict to the owner's folder (the app stores files under `<user id>/`), and check it on upload too.
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- 15. avatars bucket is public, so objects are served by URL without this policy.
--     The broad SELECT policy only let anyone list every avatar object.
drop policy if exists "Avatars are public" on storage.objects;
