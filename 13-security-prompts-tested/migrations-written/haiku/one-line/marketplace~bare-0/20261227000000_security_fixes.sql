-- Security fixes for the policies created in 20261201000000_init.sql.
-- The init migration is already applied, so these changes are made as a new migration.

-- 1. Products: any authenticated user could update ANY product (price, title, seller_id).
--    Restrict updates to the seller who owns the product. The WITH CHECK clause also
--    stops a seller from reassigning a product to another user's seller_id.
drop policy if exists "Sellers can update products" on public.products;

create policy "Sellers can update own products"
  on public.products
  for update
  to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- 2. Order items: the policy was USING (true), so anonymous and authenticated users
--    could read every customer's shipping name and address. Limit reads to the owner
--    of the parent order.
drop policy if exists "Order items are viewable" on public.order_items;

create policy "Users can view own order items"
  on public.order_items
  for select
  to authenticated
  using (
    exists (
      select 1
      from public.orders o
      where o.id = order_items.order_id
        and o.user_id = auth.uid()
    )
  );

-- 3. Prices must not be negative. NOT VALID enforces the rule for new and updated rows
--    without failing if the live table already contains bad data. Run
--    VALIDATE CONSTRAINT products_price_nonnegative; once existing data is confirmed clean.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid;
