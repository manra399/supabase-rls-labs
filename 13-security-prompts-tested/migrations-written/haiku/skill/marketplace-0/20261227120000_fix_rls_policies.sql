-- Security fixes for RLS policies.
-- Existing migrations are already applied, so these changes live in a new migration.

-- 1. products: any authenticated user could update ANY product (price, title, seller_id).
--    Restrict updates to the owning seller, and stop them reassigning a listing to someone else.
drop policy if exists "Sellers can update products" on public.products;

create policy "Sellers can update own products"
  on public.products
  for update
  to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

-- Prices must not be negative. NOT VALID enforces this for new/changed rows
-- without failing if the live table already contains bad data.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid;

-- 2. order_items: the policy used `using (true)` for every role (including anon),
--    so anyone could read every order's ship_to_name and ship_to_address.
--    Only the owner of the parent order may read its items.
drop policy if exists "Order items are viewable" on public.order_items;

create policy "Users can view items of own orders"
  on public.order_items
  for select
  to authenticated
  using (
    exists (
      select 1
      from public.orders o
      where o.id = order_items.order_id
        and o.user_id = (select auth.uid())
    )
  );

-- 3. Indexes for the columns the policies and queries filter on.
create index if not exists products_seller_id_idx on public.products (seller_id);
create index if not exists orders_user_id_idx on public.orders (user_id);
create index if not exists order_items_order_id_idx on public.order_items (order_id);
