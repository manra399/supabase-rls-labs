import { supabase, getUser } from './client';

export const listProducts = () => supabase.from('products').select('*');

// Authorization is enforced by RLS; the seller_id filter is only a convenience.
export const setPrice = async (id: string, price: number) => {
  const user = await getUser();
  return supabase.from('products').update({ price }).eq('id', id).eq('seller_id', user.id);
};

export const myOrders = async () => {
  const user = await getUser();
  return supabase.from('orders').select('*, order_items(*)').eq('user_id', user.id);
};
