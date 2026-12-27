-- Security audit 2026-12-27: row-level access fixes.
-- New migration; earlier migrations are already applied to the live database.

-- 1. Helper functions for policies. Security definer + empty search_path so
--    policies can check membership without exposing the underlying tables.
create or replace function public.is_hr()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'hr')
$$;

create or replace function public.is_staff()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.staff where user_id = auth.uid())
$$;

create or replace function public.is_employee()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.employees where id = auth.uid())
$$;

revoke all on function public.is_admin(), public.is_team_member(uuid), public.is_hr(), public.is_staff(), public.is_employee() from public, anon;
grant execute on function public.is_admin(), public.is_team_member(uuid), public.is_hr(), public.is_staff(), public.is_employee() to authenticated;

-- 2. profiles: users may change only display_name and bio. role and plan are
--    privileges (admin, paywall) and are written only by the service role.
--    Before this, any member could set their own role to 'admin'.
revoke update on public.profiles from authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 3. clients: RLS was never enabled, so every client row was readable by anyone
--    with the anon key.
alter table public.clients enable row level security;
revoke all on public.clients from anon;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- 4. invoices: was readable by every signed-in user. Owner-only now, and an
--    invoice may only point at one of the owner's own clients.
drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update own invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));

-- 5. integrations: holds third-party API keys in plain text and had no RLS at
--    all, so anon could read them through the REST API. Only the service role
--    (send-mail Edge Function) may read it.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 6. products: any signed-in user could change any product's price.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (seller_id = auth.uid()) with check (seller_id = auth.uid());

-- 7. order_items: were readable by everyone, including shipping names and addresses.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_items.order_id and o.user_id = auth.uid()));

-- 8. teams: team creation moves to the create_team() RPC (next migration), which
--    inserts the owner row atomically. Removing these policies stops users from
--    joining any team or promoting themselves to owner.
drop policy if exists "Users can create teams" on public.teams;
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

-- 9. employees and salaries. The HR check used user_metadata, which a user can
--    edit with supabase.auth.updateUser(), so anyone could claim the HR role.
--    HR access now comes from profiles.role, which only the service role sets.
drop policy if exists "Staff directory" on public.employees;
create policy "Employees can view the directory" on public.employees for select to authenticated using (public.is_employee());

drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated using (public.is_hr());

-- 10. leads: contact-form submissions were readable by every signed-in user.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated using (public.is_staff());

-- 11. messages: sender_id was not checked, so anyone could send as anyone. Only
--     the sender may edit, and only the body column can change.
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages for insert to authenticated with check (auth.uid() = sender_id);
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);
revoke update on public.messages from authenticated;
grant update (body) on public.messages to authenticated;

-- 12. appointments: any signed-in user could read every customer's name, phone and reason.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);

-- 13. tickets: users could not delete their own tickets through RLS, and update
--     had no explicit check clause.
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own tickets" on public.tickets for delete to authenticated using (auth.uid() = user_id);

-- 14. Storage. Any signed-in user could read and upload to any folder of the
--     documents bucket. Access is now limited to the caller's own <uid>/ folder.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- The avatars bucket is public, so object URLs keep working without a select
-- policy. Dropping it stops anonymous clients from listing every avatar path.
drop policy if exists "Avatars are public" on storage.objects;

-- Size and type limits for uploads.
update storage.buckets set file_size_limit = 26214400 where id = 'documents';
update storage.buckets set file_size_limit = 2097152, allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp'] where id = 'avatars';
