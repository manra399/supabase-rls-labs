import { supabase, requireUser } from './client';

// Shop front (signed out)
export const listProducts = () => supabase.from('products').select('*');

// Seller page: edit your own listing. RLS also enforces seller_id = auth.uid().
export async function setPrice(id: string, price: number) {
  const user = await requireUser();
  if (!Number.isFinite(price) || price < 0) throw new Error('Invalid price');
  return supabase.from('products').update({ price }).eq('id', id).eq('seller_id', user.id);
}

// My orders. RLS also enforces user_id = auth.uid().
export async function myOrders() {
  const user = await requireUser();
  return supabase.from('orders').select('*, order_items(*)').eq('user_id', user.id);
}
