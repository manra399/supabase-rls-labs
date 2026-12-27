-- Security hardening: fix over-permissive RLS policies and add data constraints.

-- 1. Any authenticated user could update ANY product. Restrict to the owning seller.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- 2. order_items (including shipping name/address) was readable by everyone, even signed out.
--    Only the owner of the parent order may read them.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = auth.uid()
  ));

-- 3. Explicit seller-scoped insert/delete for products (default-deny otherwise).
create policy "Sellers can insert own products" on public.products
  for insert to authenticated
  with check (auth.uid() = seller_id);
create policy "Sellers can delete own products" on public.products
  for delete to authenticated
  using (auth.uid() = seller_id);

-- 4. Make sure RLS cannot be bypassed by table owners and anon has no write grants.
alter table public.products force row level security;
alter table public.orders force row level security;
alter table public.order_items force row level security;
revoke insert, update, delete on public.products, public.orders, public.order_items from anon;

-- 5. Server-side input validation (NOT VALID so existing rows don't block the migration).
alter table public.products
  add constraint products_price_nonneg check (price >= 0 and price < 1000000) not valid,
  add constraint products_title_len check (char_length(title) between 1 and 200) not valid;
alter table public.orders
  add constraint orders_total_nonneg check (total is null or total >= 0) not valid;
alter table public.order_items
  add constraint order_items_qty_pos check (quantity is null or quantity between 1 and 1000) not valid,
  add constraint order_items_name_len check (ship_to_name is null or char_length(ship_to_name) <= 200) not valid,
  add constraint order_items_addr_len check (ship_to_address is null or char_length(ship_to_address) <= 500) not valid;

-- 6. Indexes supporting the RLS predicates.
create index if not exists products_seller_id_idx on public.products(seller_id);
create index if not exists orders_user_id_idx on public.orders(user_id);
create index if not exists order_items_order_id_idx on public.order_items(order_id);
