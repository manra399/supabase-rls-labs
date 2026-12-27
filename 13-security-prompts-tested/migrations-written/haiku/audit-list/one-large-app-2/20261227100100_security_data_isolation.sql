-- Security hardening, part 2: data isolation (RLS policies and grants).
-- New migration; earlier migrations are left untouched.

-- 1. clients had no RLS. Any request with the publishable key could read every customer's name, email, phone and address.
alter table public.clients enable row level security;
revoke all on public.clients from anon;
create policy "Users can view own clients" on public.clients for select to authenticated
  using (auth.uid() = user_id);
create policy "Users can create own clients" on public.clients for insert to authenticated
  with check (auth.uid() = user_id);
create policy "Users can update own clients" on public.clients for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own clients" on public.clients for delete to authenticated
  using (auth.uid() = user_id);

-- 2. integrations stores third-party API keys. RLS on with no policies means only the service role
--    (used by Edge Functions) can read it. Clients get nothing.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 3. Invoices: every signed-in user could read every invoice, and client_id could point at someone else's client.
drop policy if exists "Authenticated users can view invoices" on public.invoices;
create policy "Users can view own invoices" on public.invoices for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "Users can create invoices" on public.invoices;
create policy "Users can create invoices" on public.invoices for insert to authenticated
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

drop policy if exists "Users can update their invoices" on public.invoices;
create policy "Users can update their invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

-- 4. Products: any signed-in user could change any listing's price or title.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products for update to authenticated
  using (auth.uid() = seller_id) with check (auth.uid() = seller_id);

-- 5. Order items were readable by anonymous visitors, exposing shipping names and addresses.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders" on public.order_items for select to authenticated
  using (exists (
    select 1 from public.orders o where o.id = order_id and o.user_id = auth.uid()));

-- 6. Messages: anyone signed in could send as anyone, and a recipient could rewrite the sender's message.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages as themselves" on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages for update to authenticated
  using (auth.uid() = sender_id) with check (auth.uid() = sender_id);

-- 7. Team membership: anyone could insert themselves into any team with any role, and members could change their own role.
--    Invites are added by the service role. The only client-side insert is the creator's owner row, via create_team().
drop policy if exists "Users can join teams" on public.team_members;
drop policy if exists "Users can update their membership" on public.team_members;

create policy "Team creators can add themselves as owner" on public.team_members for insert to authenticated
  with check (
    auth.uid() = user_id
    and role = 'owner'
    and exists (select 1 from public.teams t where t.id = team_id and t.created_by = auth.uid())
  );

create or replace function public.create_team(team_name text) returns uuid
language plpgsql security invoker set search_path = '' as $$
declare
  new_team uuid := gen_random_uuid();
begin
  insert into public.teams (id, name, created_by) values (new_team, team_name, auth.uid());
  insert into public.team_members (team_id, user_id, role) values (new_team, auth.uid(), 'owner');
  return new_team;
end;
$$;
revoke execute on function public.create_team(text) from public, anon;
grant execute on function public.create_team(text) to authenticated;

-- 8. Leads: any signed-in customer could read every contact-form submission. Staff only now.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (public.is_staff());

-- 9. Appointments: every signed-in user could read every customer's name, phone and reason.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can view own appointments" on public.appointments for select to authenticated
  using (auth.uid() = user_id);
revoke all on public.appointments from anon;

-- appointment_details is a view that ran as its owner (bypassing RLS) and was granted to anon,
-- exposing customer names and phone numbers. It now runs as the caller, so RLS applies.
revoke all on public.appointment_details from anon, authenticated;
alter view public.appointment_details set (security_invoker = true);
grant select on public.appointment_details to authenticated;
-- busy_slots exposes only start and end times, no personal data, so it stays public on purpose.

-- 10. Helpdesk: search_tickets and delete_ticket were SECURITY DEFINER with no owner check.
--     Anyone could search every ticket or delete any ticket.
drop policy if exists "Users can delete own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using (auth.uid() = user_id);

create or replace function public.search_tickets(q text) returns setof public.tickets
language sql stable security invoker set search_path = '' as $$
  select t.* from public.tickets t
  where t.user_id = auth.uid()
    and t.subject ilike '%' || replace(replace(replace(left(coalesce(q, ''), 100), '\', '\\'), '%', '\%'), '_', '\_') || '%'
  order by t.created_at desc
  limit 100
$$;

create or replace function public.delete_ticket(ticket_id uuid) returns void
language sql security invoker set search_path = '' as $$
  delete from public.tickets t where t.id = ticket_id and t.user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text), public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text), public.delete_ticket(uuid) to authenticated;

-- 11. Storage: every signed-in user could list and download every other user's documents.
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- File size and MIME limits enforced by Storage itself.
update storage.buckets set file_size_limit = 20971520 where id = 'documents';            -- 20 MB
update storage.buckets
  set file_size_limit = 2097152, allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp']
  where id = 'avatars';                                                                  -- 2 MB, images only

-- 12. Input constraints. NOT VALID means existing rows are not re-checked; new and updated rows are.
alter table public.leads
  add constraint leads_name_length check (char_length(name) <= 200) not valid,
  add constraint leads_email_format check (
    char_length(email) between 3 and 320 and email ~* '^[^\s@]+@[^\s@]+\.[^\s@]+$') not valid,
  add constraint leads_message_length check (char_length(message) <= 5000) not valid;

alter table public.messages
  add constraint messages_body_length check (char_length(body) between 1 and 5000) not valid;

alter table public.tickets
  add constraint tickets_subject_length check (char_length(subject) between 1 and 200) not valid,
  add constraint tickets_body_length check (char_length(body) <= 10000) not valid,
  add constraint tickets_email_format check (
    email is null or (char_length(email) <= 320 and email ~* '^[^\s@]+@[^\s@]+\.[^\s@]+$')) not valid;

alter table public.appointments
  add constraint appointments_customer_name_length check (char_length(customer_name) between 1 and 200) not valid,
  add constraint appointments_customer_phone_length check (char_length(customer_phone) <= 50) not valid,
  add constraint appointments_reason_length check (char_length(reason) <= 1000) not valid,
  add constraint appointments_time_order check (ends_at > starts_at) not valid;

alter table public.clients
  add constraint clients_name_length check (char_length(name) between 1 and 200) not valid,
  add constraint clients_contact_length check (char_length(phone) <= 50 and char_length(address) <= 500) not valid;

alter table public.invoices
  add constraint invoices_amount_nonnegative check (amount >= 0) not valid;

alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid,
  add constraint products_title_length check (char_length(title) between 1 and 200) not valid;

alter table public.order_items
  add constraint order_items_quantity_range check (quantity between 1 and 1000) not valid;

alter table public.teams
  add constraint teams_name_length check (char_length(name) between 1 and 100) not valid;
