import { supabase, user } from './client';

export const listProducts = () => supabase.from('products').select('*');
// Authorization is enforced by RLS (seller_id = auth.uid()); the filter is just a convenience.
export const setPrice = (id: string, price: number) =>
  supabase.from('products').update({ price }).eq('id', id).eq('seller_id', user?.id ?? '');
export const myOrders = () =>
  supabase.from('orders').select('*, order_items(*)').eq('user_id', user?.id ?? '');
