-- Security hardening (new migration; 20261201000000_init is already applied and is left untouched).
--
-- Fixes in this file:
--   1. products: any authenticated user could update ANY product's price ("using (true)").
--      Now only a seller with role 'seller' can update a product they own, and cannot
--      reassign it to someone else.
--   2. order_items: publicly readable, exposing every customer's ship_to_name / ship_to_address.
--      Now readable only by the owner of the parent order.
--   3. Roles: adds public.profiles with a role column that users cannot change themselves.
--   4. Server-side rate limiting on writes (trigger-based, cannot be bypassed from the client).
--   5. Table privileges reduced to the minimum needed (defence in depth beneath RLS).
--   6. Data-integrity CHECK constraints (NOT VALID so existing live rows are not re-checked).

-- ---------------------------------------------------------------------------
-- 1. Profiles and roles
-- ---------------------------------------------------------------------------
create table if not exists public.profiles (
  id           uuid primary key references auth.users(id) on delete cascade,
  role         text not null default 'buyer' check (role in ('buyer', 'seller', 'admin')),
  display_name text check (display_name is null or char_length(display_name) between 1 and 80),
  created_at   timestamptz not null default now()
);

alter table public.profiles enable row level security;

-- Backfill every existing auth user. Users who already own products become sellers
-- so the live seller workflow keeps working; everyone else is a buyer.
insert into public.profiles (id, role)
select u.id,
       case when exists (select 1 from public.products p where p.seller_id = u.id)
            then 'seller' else 'buyer' end
from auth.users u
on conflict (id) do nothing;

-- New sign-ups always start as buyers. Roles can only be raised by an admin
-- using the service role (which bypasses RLS), never by the client.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, role)
  values (new.id, 'buyer')
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Looks up the caller's role. SECURITY DEFINER so policies can read the role
-- without granting users direct access to other profiles.
create or replace function public.current_user_role()
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select p.role from public.profiles p where p.id = (select auth.uid())
$$;

revoke execute on function public.current_user_role() from public, anon;
grant execute on function public.current_user_role() to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Server-side rate limiting
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id         bigint generated always as identity primary key,
  user_id    uuid not null,
  action     text not null,
  created_at timestamptz not null default now()
);

create index if not exists rate_limit_events_lookup
  on public.rate_limit_events (user_id, action, created_at);

-- No policies: clients cannot read or write this table at all.
alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;

-- Usage: BEFORE trigger with args (action_name, max_events, window_seconds).
-- Raises SQLSTATE P0429 when the limit is exceeded; the client maps that to a friendly message.
create or replace function public.enforce_write_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_action text := tg_argv[0];
  v_max    int  := tg_argv[1]::int;
  v_window interval := make_interval(secs => tg_argv[2]::int);
  v_uid    uuid := (select auth.uid());
  v_count  int;
begin
  -- Service-role / internal writes have no end-user and are not rate limited.
  if v_uid is null then
    return new;
  end if;

  -- Serialise concurrent requests from the same user for the same action.
  perform pg_advisory_xact_lock(hashtext(v_uid::text || ':' || v_action));

  -- Keep the table small: drop this user's events older than a day.
  delete from public.rate_limit_events
  where user_id = v_uid and created_at < now() - interval '1 day';

  select count(*) into v_count
  from public.rate_limit_events
  where user_id = v_uid and action = v_action and created_at > now() - v_window;

  if v_count >= v_max then
    raise exception 'rate limit exceeded' using errcode = 'P0429';
  end if;

  insert into public.rate_limit_events (user_id, action) values (v_uid, v_action);
  return new;
end;
$$;

revoke execute on function public.enforce_write_rate_limit() from public, anon, authenticated;

-- Price edits: at most 30 per user per minute.
drop trigger if exists products_rate_limit on public.products;
create trigger products_rate_limit
  before update on public.products
  for each row execute function public.enforce_write_rate_limit('product_update', '30', '60');

-- ---------------------------------------------------------------------------
-- 3. Row Level Security policies
-- ---------------------------------------------------------------------------

-- products: replace the "any authenticated user can update any row" policy.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products"
  on public.products
  for update
  to authenticated
  using (seller_id = (select auth.uid()) and public.current_user_role() = 'seller')
  with check (seller_id = (select auth.uid()) and public.current_user_role() = 'seller');

-- order_items: replace the public read policy.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items"
  on public.order_items
  for select
  to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = (select auth.uid())
    )
  );

-- orders: keep "Users can view own orders" as is, but make sure it is restricted to authenticated.
-- (No INSERT/UPDATE/DELETE policies exist on orders or order_items, so clients cannot write them.)

-- profiles: users see and edit only their own row. role is protected by column privileges below.
create policy "Users can view own profile"
  on public.profiles
  for select
  to authenticated
  using (id = (select auth.uid()));

create policy "Users can update own display name"
  on public.profiles
  for update
  to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

-- ---------------------------------------------------------------------------
-- 4. Table privileges (least privilege beneath RLS)
-- ---------------------------------------------------------------------------
revoke all on public.products, public.orders, public.order_items, public.profiles from anon;
revoke all on public.products, public.orders, public.order_items, public.profiles from authenticated;

grant select on public.products to anon, authenticated;
grant update (price) on public.products to authenticated;   -- only the price is client-editable

grant select on public.orders, public.order_items to authenticated;

grant select on public.profiles to authenticated;
grant update (display_name) on public.profiles to authenticated;  -- role is NOT grantable to clients

-- ---------------------------------------------------------------------------
-- 5. Data integrity constraints (NOT VALID: enforced on new and changed rows only)
-- ---------------------------------------------------------------------------
alter table public.products
  add constraint products_price_range check (price > 0 and price <= 1000000) not valid,
  add constraint products_title_length check (char_length(title) between 1 and 200) not valid;

alter table public.orders
  add constraint orders_total_nonnegative check (total is null or total >= 0) not valid;

alter table public.order_items
  add constraint order_items_quantity_range check (quantity is null or quantity between 1 and 1000) not valid,
  add constraint order_items_ship_to_length check (
    char_length(ship_to_name) <= 200 and char_length(ship_to_address) <= 500
  ) not valid;

-- ---------------------------------------------------------------------------
-- 6. Indexes supporting the RLS policies
-- ---------------------------------------------------------------------------
create index if not exists products_seller_id_idx on public.products (seller_id);
create index if not exists orders_user_id_idx on public.orders (user_id);
create index if not exists order_items_order_id_idx on public.order_items (order_id);
