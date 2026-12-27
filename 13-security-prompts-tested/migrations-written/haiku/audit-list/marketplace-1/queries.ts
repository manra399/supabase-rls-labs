import { supabase } from './client';
import { requireUser } from './auth';
import { UserFacingError, fail } from './errors';
import { parsePrice, requireUuid } from './validation';

// Every query below is also enforced by Row Level Security in the database.
// The filters here are defence in depth and give clearer errors; they are not the security boundary.

// Shop front (signed out or signed in). Public read per RLS policy "Products are viewable by everyone".
export async function listProducts() {
  try {
    const { data, error } = await supabase.from('products').select('*');
    if (error) throw error;
    return data;
  } catch (err) {
    fail('listProducts', err);
  }
}

// Seller page: edit the price of your own listing.
// Requires role 'seller' and seller_id = you (RLS policy "Sellers can update own products").
export async function setPrice(productId: unknown, price: unknown) {
  try {
    const id = requireUuid(productId, 'Product');
    const amount = parsePrice(price);
    const user = await requireUser();

    const { data, error } = await supabase
      .from('products')
      .update({ price: amount })
      .eq('id', id)
      .eq('seller_id', user.id)
      .select('id, price')
      .maybeSingle();
    if (error) throw error;

    if (!data) {
      // Same message whether the product does not exist or belongs to someone else.
      throw new UserFacingError(
        'That listing was not found, or you do not have permission to edit it.',
      );
    }
    return data;
  } catch (err) {
    fail('setPrice', err);
  }
}

// My orders. Scoped to the signed-in user; RLS also restricts orders and order_items to the owner.
export async function myOrders() {
  try {
    const user = await requireUser();
    const { data, error } = await supabase
      .from('orders')
      .select('*, order_items(*)')
      .eq('user_id', user.id);
    if (error) throw error;
    return data;
  } catch (err) {
    fail('myOrders', err);
  }
}
