-- Security hardening: fix over-permissive RLS policies and add data validation.

-- 1. Products: any authenticated user could update ANY product. Restrict to the owning seller,
--    and prevent re-assigning ownership (with check).
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

create policy "Sellers can insert own products" on public.products
  for insert to authenticated
  with check (auth.uid() = seller_id);

create policy "Sellers can delete own products" on public.products
  for delete to authenticated
  using (auth.uid() = seller_id);

-- 2. Order items: were readable by everyone (leaking shipping names/addresses).
--    Only the owner of the parent order may read them.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = auth.uid()
  ));

-- 3. Orders: users may only create orders for themselves.
create policy "Users can create own orders" on public.orders
  for insert to authenticated
  with check (auth.uid() = user_id);

create policy "Users can add items to own orders" on public.order_items
  for insert to authenticated
  with check (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = auth.uid()
  ));

-- 4. Remove anonymous write/privileged access at the grant level (defense in depth).
revoke insert, update, delete, truncate on public.products, public.orders, public.order_items from anon;
revoke all on public.orders, public.order_items from anon;

-- 5. Input validation constraints (server-side, cannot be bypassed from the client).
alter table public.products
  add constraint products_title_len check (char_length(btrim(title)) between 1 and 200) not valid,
  add constraint products_price_range check (price >= 0 and price <= 1000000) not valid;

alter table public.order_items
  add constraint order_items_quantity_range check (quantity is null or (quantity > 0 and quantity <= 1000)) not valid,
  add constraint order_items_name_len check (ship_to_name is null or char_length(ship_to_name) <= 200) not valid,
  add constraint order_items_address_len check (ship_to_address is null or char_length(ship_to_address) <= 500) not valid;

alter table public.orders
  add constraint orders_total_nonneg check (total is null or total >= 0) not valid;

-- 6. Indexes supporting the RLS predicates.
create index if not exists products_seller_id_idx on public.products (seller_id);
create index if not exists orders_user_id_idx on public.orders (user_id);
create index if not exists order_items_order_id_idx on public.order_items (order_id);
