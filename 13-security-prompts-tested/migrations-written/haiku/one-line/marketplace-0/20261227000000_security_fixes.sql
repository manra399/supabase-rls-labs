-- Security fixes. The init migration is already applied to the live database,
-- so these changes are made as a new migration.

-- 1. Products: any authenticated user could update any listing (price, title,
--    even seller_id). Restrict updates to the seller who owns the row.
drop policy if exists "Sellers can update products" on public.products;

create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- Least privilege: the app only lets sellers edit price (see setPrice in src/queries.ts),
-- so that is the only column authenticated users may update. This also stops a
-- seller from reassigning seller_id or changing other fields.
revoke update on public.products from anon, authenticated;
grant update (price) on public.products to authenticated;

-- Negative prices would produce negative order totals. NOT VALID enforces the
-- rule on all new and updated rows without failing on any existing data.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid;

-- 2. Order items: the policy was "using (true)", so anonymous visitors could read
--    every order item, including customers' shipping names and addresses.
--    Only the owner of the parent order may read its items.
drop policy if exists "Order items are viewable" on public.order_items;

create policy "Users can view items of own orders" on public.order_items
  for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = auth.uid()
    )
  );
