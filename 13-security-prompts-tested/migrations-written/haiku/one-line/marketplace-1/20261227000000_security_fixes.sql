-- Security fixes for policies created in 20261201000000_init.sql.
-- Applied as a new migration because the init migration is already live.

-- 1. products: only the owning seller may update a listing.
--    Previously any authenticated user could update any product (price, title, seller_id).
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products"
  on public.products for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- 2. order_items: previously readable by anyone (including anon), exposing
--    ship_to_name and ship_to_address for every order. Limit to the buyer of the order.
drop policy if exists "Order items are viewable" on public.order_items;
create policy "Users can view own order items"
  on public.order_items for select to authenticated
  using (
    exists (
      select 1 from public.orders o
      where o.id = order_items.order_id
        and o.user_id = auth.uid()
    )
  );

-- 3. Prevent negative prices from being written (new and updated rows).
--    NOT VALID skips scanning existing rows; run
--    ALTER TABLE public.products VALIDATE CONSTRAINT products_price_nonnegative;
--    once existing data is confirmed clean.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0) not valid;
