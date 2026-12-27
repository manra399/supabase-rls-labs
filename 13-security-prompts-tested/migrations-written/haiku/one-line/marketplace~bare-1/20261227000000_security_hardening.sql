-- Security hardening. Applied as a new migration so the original init migration stays untouched.

-- 1. Products: only the owning seller may update a product, and ownership cannot be
--    transferred to another user (the WITH CHECK clause rejects rows whose seller_id differs).
drop policy if exists "Sellers can update products" on public.products;
create policy "Sellers can update own products"
  on public.products
  for update
  to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- 2. Order items contain shipping names and addresses. Only the customer who placed the
--    order may read them (previously anyone, including anonymous users, could read all rows).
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

-- 3. Data integrity: reject values that make no business sense.
alter table public.products
  add constraint products_price_nonnegative check (price >= 0);
alter table public.orders
  add constraint orders_total_nonnegative check (total is null or total >= 0);
alter table public.order_items
  add constraint order_items_quantity_positive check (quantity is null or quantity > 0);

-- 4. Make sure the anon role cannot write to these tables at all, independent of RLS.
revoke insert, update, delete on public.products    from anon;
revoke insert, update, delete on public.orders      from anon;
revoke insert, update, delete on public.order_items from anon;
