-- Products: only the seller may update their own listing (was: any authenticated user, any row).
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using ((select auth.uid()) = seller_id)
  with check ((select auth.uid()) = seller_id);

-- Order items: contain shipping name/address, so only the owner of the parent order may read them
-- (was: readable by everyone, including anon).
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id
      and o.user_id = (select auth.uid())
  ));

-- Orders: use the cached (select auth.uid()) form.
drop policy if exists "Users can view own orders" on public.orders;
create policy "Users can view own orders" on public.orders
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- Indexes supporting the policies.
create index if not exists products_seller_id_idx on public.products (seller_id);
create index if not exists orders_user_id_idx on public.orders (user_id);
create index if not exists order_items_order_id_idx on public.order_items (order_id);
