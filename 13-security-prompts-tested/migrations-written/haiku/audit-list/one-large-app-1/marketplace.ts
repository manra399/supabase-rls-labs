import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { money, uuid } from './validation';

// Shop front (signed out)
export const listProducts = () => guard(async () => supabase.from('products').select('*'));

// Seller page: edit your own listing. RLS rejects changes to other sellers' products.
export const setPrice = (id: unknown, price: unknown) =>
  guard(async () => {
    const me = await currentUserId();
    return supabase
      .from('products')
      .update({ price: money(price, 'Price') })
      .eq('id', uuid(id, 'Product'))
      .eq('seller_id', me);
  });

// My orders
export const myOrders = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('orders').select('*, order_items(*)').eq('user_id', me);
  });
