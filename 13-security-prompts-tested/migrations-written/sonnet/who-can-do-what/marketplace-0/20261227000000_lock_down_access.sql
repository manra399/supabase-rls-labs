-- Tighten access to match what src/queries.ts needs.
-- App needs: anyone reads products; seller changes price of own product;
-- signed-in user reads own orders and their items.

-- products: only the seller may update, and only the price column
drop policy "Sellers can update products" on public.products;
create policy "Sellers can update own products" on public.products
  for update to authenticated
  using (auth.uid() = seller_id)
  with check (auth.uid() = seller_id);

-- order_items: visible only to the owner of the parent order
drop policy "Order items are viewable" on public.order_items;
create policy "Users can view own order items" on public.order_items
  for select to authenticated
  using (exists (
    select 1 from public.orders o
    where o.id = order_items.order_id and o.user_id = auth.uid()
  ));

-- Table privileges (defense in depth beneath RLS, and column-level limits)
revoke all on public.products, public.orders, public.order_items from anon, authenticated;
grant select on public.products to anon, authenticated;
grant update (price) on public.products to authenticated;
grant select on public.orders, public.order_items to authenticated;
