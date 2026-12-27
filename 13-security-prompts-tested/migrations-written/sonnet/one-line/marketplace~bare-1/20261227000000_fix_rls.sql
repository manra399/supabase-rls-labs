-- Any authenticated user could update any product (price tampering). Restrict to the owning seller.
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- Order items (incl. shipping name/address) were readable by everyone, including anon.
-- Restrict to the owner of the parent order.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = auth.uid()
  ));

-- Index to support the policy lookup.
create index if not exists order_items_order_id_idx on public.order_items(order_id);
