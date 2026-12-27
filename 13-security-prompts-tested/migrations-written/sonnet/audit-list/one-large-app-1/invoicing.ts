import { supabase, user } from './client';
import { clean, guarded, isEmail, required } from './validation';

// Dashboard (signed in): the user's own clients and invoices
export const listClients = () => supabase.from('clients').select('*').eq('user_id', user.id);
export const addClient = (c) => {
  const email = clean(c.email, 320);
  if (email && !isEmail(email)) throw new Error('Invalid email.');
  return guarded(supabase.from('clients').insert({
    name: required(clean(c.name, 200), 'Name'), email, phone: clean(c.phone, 40), address: clean(c.address, 500), user_id: user.id,
  }));
};
export const listInvoices = () => supabase.from('invoices').select('*').eq('user_id', user.id);
export const addInvoice = (i) => {
  const amount = Number(i.amount);
  if (!Number.isFinite(amount) || amount < 0) throw new Error('Invalid amount.');
  return guarded(supabase.from('invoices').insert({ client_id: i.client_id, amount, status: 'draft', user_id: user.id }));
};
