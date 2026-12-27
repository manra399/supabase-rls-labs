-- Any authenticated user could update any product (and reassign seller_id).
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- order_items (including shipping name/address) was readable by everyone, even anonymous.
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = (select auth.uid())
  ));

-- Reject negative prices on new/changed rows without failing on existing data.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid;
