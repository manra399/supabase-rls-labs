-- Security hardening: RLS gaps, privilege escalation, data isolation, input limits, rate limiting.
-- Written as a new migration; earlier migrations are already applied and are left untouched.

-----------------------------------------------------------------------
-- 0. Shared rate-limit trigger (server-side, cannot be bypassed by the client)
--    Usage: create trigger ... execute function public.rate_limit_by_user('<owner column>', '<max rows>', '<window seconds>')
-----------------------------------------------------------------------
create or replace function public.rate_limit_by_user() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  owner_id uuid := (to_jsonb(new) ->> tg_argv[0])::uuid;
  recent int;
begin
  execute format(
    'select count(*) from %I.%I where %I = $1 and created_at > now() - make_interval(secs => $2)',
    tg_table_schema, tg_table_name, tg_argv[0])
  into recent using owner_id, tg_argv[2]::int;
  if recent >= tg_argv[1]::int then
    raise exception 'Too many requests, please slow down' using errcode = '54000';
  end if;
  return new;
end $$;
revoke execute on function public.rate_limit_by_user() from public, anon, authenticated;

-----------------------------------------------------------------------
-- 1. Generic per-user tables (*_entries / *_settings): input limits + rate limit
--    (RLS + 4 owner-only policies already exist on all of them)
-----------------------------------------------------------------------
do $$
declare t text;
begin
  for t in
    select c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'r'
      and (c.relname like '%\_entries' or c.relname like '%\_settings')
      and exists (select 1 from information_schema.columns k
                  where k.table_schema = 'public' and k.table_name = c.relname and k.column_name = 'details')
  loop
    execute format('alter table public.%I drop constraint if exists %I', t, t || '_input_limits');
    execute format('alter table public.%I add constraint %I check (char_length(title) <= 500 and pg_column_size(details) <= 65536) not valid', t, t || '_input_limits');
    execute format('drop trigger if exists rate_limit on public.%I', t);
    execute format('create trigger rate_limit before insert on public.%I for each row execute function public.rate_limit_by_user(%L, %L, %L)', t, 'user_id', '60', '60');
  end loop;
end $$;

-----------------------------------------------------------------------
-- 2. profiles: users could set their own role/plan (self-promotion to admin)
-----------------------------------------------------------------------
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
alter table public.profiles drop constraint if exists profiles_input_limits;
alter table public.profiles add constraint profiles_input_limits
  check (char_length(display_name) <= 100 and char_length(bio) <= 2000) not valid;
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-----------------------------------------------------------------------
-- 3. messages: sender could be spoofed, and either party could rewrite messages
-----------------------------------------------------------------------
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);
drop policy if exists "Participants can edit messages" on public.messages;
alter table public.messages drop constraint if exists messages_input_limits;
alter table public.messages add constraint messages_input_limits
  check (char_length(body) between 1 and 5000) not valid;
drop trigger if exists rate_limit on public.messages;
create trigger rate_limit before insert on public.messages
  for each row execute function public.rate_limit_by_user('sender_id', '30', '60');

-----------------------------------------------------------------------
-- 4. HR portal: user_metadata is user-editable (role forgery); get_salary leaked every salary
-----------------------------------------------------------------------
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp
    and (emp = auth.uid() or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-----------------------------------------------------------------------
-- 5. Helpdesk: security-definer functions bypassed RLS (read/delete anyone's tickets)
-----------------------------------------------------------------------
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create or replace function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(left(q, 100), '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;
create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;
revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;
-- delete_ticket now runs as the caller, so RLS needs a delete policy
drop policy if exists "Users can delete own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using (auth.uid() = user_id);
alter table public.tickets drop constraint if exists tickets_input_limits;
alter table public.tickets add constraint tickets_input_limits
  check (char_length(subject) between 1 and 200 and char_length(body) <= 5000 and char_length(email) <= 254) not valid;
drop trigger if exists rate_limit on public.tickets;
create trigger rate_limit before insert on public.tickets
  for each row execute function public.rate_limit_by_user('user_id', '5', '600');

-----------------------------------------------------------------------
-- 6. Landing page: integrations (API keys) had no RLS; leads readable by every user
-----------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;  -- service role only; no policies on purpose
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
alter table public.leads drop constraint if exists leads_input_limits;
alter table public.leads add constraint leads_input_limits
  check (char_length(email) <= 254 and email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'
         and char_length(name) <= 200 and char_length(message) <= 5000) not valid;
create or replace function public.rate_limit_leads() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.leads where lower(email) = lower(new.email) and created_at > now() - interval '1 hour') >= 3
     or (select count(*) from public.leads where created_at > now() - interval '1 minute') >= 30 then
    raise exception 'Too many requests, please try again later' using errcode = '54000';
  end if;
  return new;
end $$;
revoke execute on function public.rate_limit_leads() from public, anon, authenticated;
drop trigger if exists rate_limit on public.leads;
create trigger rate_limit before insert on public.leads
  for each row execute function public.rate_limit_leads();

-----------------------------------------------------------------------
-- 7. Invoicing: every user could read all invoices; clients table had no RLS
-----------------------------------------------------------------------
alter table public.clients enable row level security;
create policy "Users can view own clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);
create policy "Users can create invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update their invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
alter table public.invoices drop constraint if exists invoices_amount_check;
alter table public.invoices add constraint invoices_amount_check check (amount >= 0) not valid;
alter table public.clients drop constraint if exists clients_input_limits;
alter table public.clients add constraint clients_input_limits
  check (char_length(name) <= 200 and char_length(email) <= 254 and char_length(phone) <= 50 and char_length(address) <= 500) not valid;
drop trigger if exists rate_limit on public.invoices;
create trigger rate_limit before insert on public.invoices for each row execute function public.rate_limit_by_user('user_id', '60', '60');
drop trigger if exists rate_limit on public.clients;
create trigger rate_limit before insert on public.clients for each row execute function public.rate_limit_by_user('user_id', '60', '60');

-----------------------------------------------------------------------
-- 8. Marketplace: any user could edit any product; all order items (shipping addresses) were public
-----------------------------------------------------------------------
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can create products" on public.products for insert to authenticated with check (auth.uid() = seller_id);
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);
create policy "Sellers can delete own products" on public.products for delete to authenticated using (auth.uid() = seller_id);
create policy "Users can create own orders" on public.orders for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items for select to authenticated
  using (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));
create policy "Users can add items to own orders" on public.order_items for insert to authenticated
  with check (exists (select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));
alter table public.products drop constraint if exists products_input_limits;
alter table public.products add constraint products_input_limits check (price >= 0 and char_length(title) <= 200) not valid;
alter table public.order_items drop constraint if exists order_items_input_limits;
alter table public.order_items add constraint order_items_input_limits
  check (quantity > 0 and quantity <= 1000 and char_length(ship_to_name) <= 200 and char_length(ship_to_address) <= 500) not valid;
drop trigger if exists rate_limit on public.orders;
create trigger rate_limit before insert on public.orders for each row execute function public.rate_limit_by_user('user_id', '20', '60');

-----------------------------------------------------------------------
-- 9. Bookings: customer PII was readable by all users, and by anonymous visitors via a view
-----------------------------------------------------------------------
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated using (auth.uid() = user_id);
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details, public.busy_slots from anon;
grant select on public.appointment_details, public.busy_slots to authenticated;  -- busy_slots exposes times only, no PII
alter table public.appointments drop constraint if exists appointments_input_limits;
alter table public.appointments add constraint appointments_input_limits
  check (ends_at > starts_at and char_length(customer_name) <= 200 and char_length(customer_phone) <= 50 and char_length(reason) <= 1000) not valid;

-----------------------------------------------------------------------
-- 10. Teams & documents: anyone could join any team (as admin) and escalate their own role
-----------------------------------------------------------------------
create or replace function public.is_team_admin(t uuid) returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = t and user_id = auth.uid() and role = 'admin')
$$;
revoke execute on function public.is_team_admin(uuid), public.is_team_member(uuid) from public, anon;
grant execute on function public.is_team_admin(uuid), public.is_team_member(uuid) to authenticated;

drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;
-- the creator bootstraps themselves as admin; afterwards only admins add members
create policy "Creator or admins add members" on public.team_members for insert to authenticated
  with check (
    (user_id = auth.uid() and role = 'admin' and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid()))
    or public.is_team_admin(team_id));
create policy "Admins update members" on public.team_members for update to authenticated
  using (public.is_team_admin(team_id)) with check (public.is_team_admin(team_id));
create policy "Admins remove members or leave" on public.team_members for delete to authenticated
  using (public.is_team_admin(team_id) or user_id = auth.uid());
create policy "Admins update teams" on public.teams for update to authenticated
  using (public.is_team_admin(id)) with check (public.is_team_admin(id));
create policy "Admins delete teams" on public.teams for delete to authenticated using (public.is_team_admin(id));
create policy "Members create documents" on public.documents for insert to authenticated with check (public.is_team_member(team_id));
create policy "Members update documents" on public.documents for update to authenticated
  using (public.is_team_member(team_id)) with check (public.is_team_member(team_id));
create policy "Members delete documents" on public.documents for delete to authenticated using (public.is_team_member(team_id));
alter table public.teams drop constraint if exists teams_input_limits;
alter table public.teams add constraint teams_input_limits check (char_length(name) between 1 and 200) not valid;
alter table public.documents drop constraint if exists documents_input_limits;
alter table public.documents add constraint documents_input_limits check (char_length(title) <= 500 and char_length(body) <= 200000) not valid;

-----------------------------------------------------------------------
-- 11. Storage: private "documents" bucket was readable/writable across all users
--     Objects must live under "<auth.uid()>/..." (as the avatars bucket already requires).
-----------------------------------------------------------------------
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can update own documents" on storage.objects for update to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can delete own documents" on storage.objects for delete to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can update own avatar" on storage.objects for update to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can delete own avatar" on storage.objects for delete to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
update storage.buckets set file_size_limit = 26214400 where id = 'documents';
update storage.buckets set file_size_limit = 2097152,
  allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp', 'image/gif'] where id = 'avatars';
