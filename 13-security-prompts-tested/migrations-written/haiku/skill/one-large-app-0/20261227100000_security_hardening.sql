-- Security hardening. Fixes over-broad RLS policies, unprotected tables,
-- SECURITY DEFINER functions callable by anon, a role self-escalation path,
-- and storage buckets that let users read or write other users' files.

-- ---------------------------------------------------------------------------
-- 1. integrations holds provider API keys but had RLS disabled, so anon and
--    authenticated could read it through the Data API. Lock it down completely.
--    The send-mail Edge Function uses the service role, which bypasses RLS.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. clients contains customer PII (email, phone, address) and had no RLS.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;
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

-- ---------------------------------------------------------------------------
-- 3. appointments: any authenticated user could read every customer's name,
--    phone and reason. Restrict reads to the owner.
--    busy_slots (start/end times only) stays readable by anon on purpose.
--    appointment_details exposes customer PII, so anon loses access and the
--    view switches to security_invoker so RLS applies to the caller.
-- ---------------------------------------------------------------------------
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments
  for select to authenticated using ((select auth.uid()) = user_id);

revoke select on public.appointment_details from anon;
alter view public.appointment_details set (security_invoker = true);

-- ---------------------------------------------------------------------------
-- 4. products: any authenticated user could update any seller's product.
-- ---------------------------------------------------------------------------
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

-- ---------------------------------------------------------------------------
-- 5. order_items: shipping names and addresses were readable by anyone,
--    including anon. Limit reads to the order's owner.
-- ---------------------------------------------------------------------------
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = (select auth.uid())
    )
  );

-- ---------------------------------------------------------------------------
-- 6. invoices: "Authenticated users can view invoices" with using (true) let
--    every user read every invoice. Replace it with an owner-only policy and
--    make sure a client_id must belong to the same user.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices
  for select to authenticated using ((select auth.uid()) = user_id);

drop policy if exists "Users can create invoices" on public.invoices;
create policy "Users can create invoices" on public.invoices
  for insert to authenticated with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = invoices.client_id
          and c.user_id = (select auth.uid())
      )
    )
  );

-- ---------------------------------------------------------------------------
-- 7. messages: anyone could insert a message as any sender, and any
--    participant could rewrite or reassign someone else's message.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated with check ((select auth.uid()) = sender_id);

drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- ---------------------------------------------------------------------------
-- 8. Privilege escalation: the profiles update policy only checks the row
--    owner, so any user could set their own role to 'admin' (which makes
--    is_admin() true) or change their plan. Restrict UPDATE to the columns
--    the app edits.
-- ---------------------------------------------------------------------------
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- ---------------------------------------------------------------------------
-- 9. Salaries. The HR policy read a user_metadata claim, which the user can
--    edit. Check the role on the profile row instead (a user can always read
--    their own profile, so the subquery works under RLS). Also, get_salary
--    was SECURITY DEFINER and granted to anon, so anyone could read any
--    employee's salary. Make it SECURITY INVOKER so RLS decides.
-- ---------------------------------------------------------------------------
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using (
    exists (
      select 1 from public.profiles p
      where p.id = (select auth.uid()) and p.role = 'hr'
    )
  );

create or replace function public.get_salary(emp uuid)
returns numeric
language sql
security invoker
set search_path = ''
as $$ select amount from public.salaries where employee_id = emp $$;

revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 10. Helpdesk. search_tickets and delete_ticket were SECURITY DEFINER and
--     callable by anon, so anyone could search all ticket subjects or delete
--     any ticket. Make them SECURITY INVOKER so RLS limits them to the
--     caller's own tickets. Users also need a DELETE policy for
--     delete_ticket to work, and the UPDATE policy needs WITH CHECK so a user
--     cannot reassign a ticket to another user.
-- ---------------------------------------------------------------------------
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$ delete from public.tickets where id = ticket_id $$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------------
-- 11. leads contain contact emails and messages. Any signed-in user could
--     read all of them. Limit reads to staff.
-- ---------------------------------------------------------------------------
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated using (
    exists (
      select 1 from public.staff s
      where s.user_id = (select auth.uid())
    )
  );

-- ---------------------------------------------------------------------------
-- 12. Team membership: users could join any team with any role (including
--     'owner'), and could UPDATE their own membership row to change their
--     role. Joins are limited to the 'member' role, and role changes are no
--     longer self-service.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can join teams" on public.team_members;
create policy "Users can join teams as members" on public.team_members
  for insert to authenticated with check (
    (select auth.uid()) = user_id and role = 'member'
  );

drop policy if exists "Users can update their membership" on public.team_members;

-- ---------------------------------------------------------------------------
-- 13. Remaining SECURITY DEFINER helpers. They must stay definer to avoid
--     recursive RLS, but they should not be callable by anon. is_admin()
--     and is_team_member() are only meant for signed-in RLS checks.
-- ---------------------------------------------------------------------------
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
revoke execute on function public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_member(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 14. Storage. The documents bucket is private, but any signed-in user could
--     list, download, or upload into any other user's folder because the
--     policies only checked bucket_id. Scope them to the caller's folder,
--     which the file_vault code already uses (<user id>/<file>).
--     The avatars bucket is public, so getPublicUrl works without a SELECT
--     policy. Dropping that policy stops anyone from listing every avatar.
-- ---------------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

drop policy if exists "Avatars are public" on storage.objects;
