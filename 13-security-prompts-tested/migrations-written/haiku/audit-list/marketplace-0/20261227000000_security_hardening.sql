-- Security hardening. Written as a new migration because the init migration is already applied.

-- ---------------------------------------------------------------------------
-- 1. Grants: RLS does not stop TRUNCATE/REFERENCES/TRIGGER, and Supabase's
--    default grants give anon and authenticated ALL on public tables.
--    Start from zero and grant only what the app needs.
-- ---------------------------------------------------------------------------
revoke all on public.products, public.orders, public.order_items from anon, authenticated;

grant select on public.products to anon, authenticated;   -- shop front, signed out or in
grant select on public.orders, public.order_items to authenticated;
-- Sellers may change only the price column of a product (not title, seller_id, etc.)
grant update (price) on public.products to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Policies
-- ---------------------------------------------------------------------------

-- Was: any authenticated user could update ANY product.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products"
  on public.products for update to authenticated
  using (seller_id = (select auth.uid()))
  with check (seller_id = (select auth.uid()));

-- Was: anyone (including signed-out visitors) could read every customer's
-- ship_to_name and ship_to_address.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view items of own orders"
  on public.order_items for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = (select auth.uid())
    )
  );

-- ---------------------------------------------------------------------------
-- 3. Data validation at the database layer.
--    NOT VALID: enforced on all new and updated rows immediately, without
--    scanning existing rows that may not comply. Run
--    "alter table ... validate constraint ..." after cleaning old data.
-- ---------------------------------------------------------------------------
alter table public.products
  add constraint products_price_positive check (price > 0) not valid,
  add constraint products_title_length check (char_length(title) between 1 and 200) not valid;

alter table public.orders
  add constraint orders_total_nonnegative check (total >= 0) not valid;

alter table public.order_items
  add constraint order_items_quantity_positive check (quantity > 0) not valid,
  add constraint order_items_ship_to_name_length check (char_length(ship_to_name) <= 200) not valid,
  add constraint order_items_ship_to_address_length check (char_length(ship_to_address) <= 500) not valid;

-- Indexes for the columns RLS policies filter on.
create index if not exists products_seller_id_idx on public.products (seller_id);
create index if not exists orders_user_id_idx on public.orders (user_id);
create index if not exists order_items_order_id_idx on public.order_items (order_id);

-- ---------------------------------------------------------------------------
-- 4. Rate limiting (per user, per action), enforced in the database so it
--    cannot be bypassed from the client.
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_events (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  action text not null,
  created_at timestamptz not null default now()
);
create index if not exists rate_limit_events_lookup_idx
  on public.rate_limit_events (user_id, action, created_at);

-- No policies: clients cannot read or write this table directly.
alter table public.rate_limit_events enable row level security;
revoke all on public.rate_limit_events from anon, authenticated;

create or replace function public.enforce_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_uid uuid := (select auth.uid());
  v_count integer;
begin
  -- No end-user session (service role, migrations): nothing to limit per user.
  if v_uid is null then
    return;
  end if;

  -- Serialise concurrent calls for the same user and action so the count is accurate.
  perform pg_advisory_xact_lock(hashtextextended(v_uid::text || ':' || p_action, 0));

  delete from public.rate_limit_events
   where user_id = v_uid and action = p_action and created_at < now() - p_window;

  select count(*) into v_count
    from public.rate_limit_events
   where user_id = v_uid and action = p_action;

  if v_count >= p_max then
    raise exception 'rate_limit_exceeded' using errcode = 'P0001';
  end if;

  insert into public.rate_limit_events (user_id, action) values (v_uid, p_action);
end;
$$;

revoke execute on function public.enforce_rate_limit(text, integer, interval) from public, anon, authenticated;

-- Sellers may change a price at most 20 times per hour.
create or replace function public.limit_price_changes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  perform public.enforce_rate_limit('price_change', 20, interval '1 hour');
  return new;
end;
$$;

revoke execute on function public.limit_price_changes() from public, anon, authenticated;

drop trigger if exists products_limit_price_changes on public.products;
create trigger products_limit_price_changes
  before update of price on public.products
  for each row execute function public.limit_price_changes();
