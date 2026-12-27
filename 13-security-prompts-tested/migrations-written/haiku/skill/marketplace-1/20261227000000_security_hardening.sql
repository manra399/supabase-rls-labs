-- Security hardening for the shop schema.
-- The init migration left three holes:
--   1. Any signed-in user could update ANY product (price, title, seller_id),
--      because the update policy was `using (true)`.
--   2. Anyone, including anonymous visitors, could read every order line,
--      including buyers' ship_to_name and ship_to_address.
--   3. anon / authenticated held broad table privileges on the commerce tables,
--      so RLS was the only thing standing between the Data API and writes.

-- 1. Sellers may only update their own listings, and cannot hand a listing
--    to another seller (WITH CHECK stops seller_id from being reassigned).
drop policy if exists "Sellers can update products" on public.products;

create policy "Sellers can update own products"
  on public.products
  for update
  to authenticated
  using ( (select auth.uid()) = seller_id )
  with check ( (select auth.uid()) = seller_id );

-- 2. Order line items (including shipping details) are visible only to the
--    buyer who owns the parent order.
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

-- 3. Remove table-level privileges the app does not need. RLS still applies
--    to whatever remains. Writes to orders and order_items are not performed
--    by the client, so they are revoked; service_role and the postgres role
--    are unaffected.
revoke all on public.products, public.orders, public.order_items from anon, authenticated;

grant select on public.products to anon, authenticated;
grant update on public.products to authenticated;  -- sellers; limited by RLS above
grant select on public.orders, public.order_items to authenticated;  -- limited by RLS above
