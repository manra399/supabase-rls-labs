import { supabase, requireUser } from './client';

// Dashboard (signed in): the user's own clients and invoices.
// Row Level Security enforces ownership server-side; user_id filters here are for clarity only.
// Only whitelisted fields are accepted so callers can't override user_id or other columns.
export const listClients = async () => {
  const user = await requireUser();
  return supabase.from('clients').select('*').eq('user_id', user.id);
};
export const addClient = async (c: { name: string; email?: string; phone?: string; address?: string }) => {
  const user = await requireUser();
  const { name, email, phone, address } = c;
  return supabase.from('clients').insert({ name, email, phone, address, user_id: user.id });
};
export const listInvoices = async () => {
  const user = await requireUser();
  return supabase.from('invoices').select('*').eq('user_id', user.id);
};
export const addInvoice = async (i: { client_id?: string; amount: number; status?: string }) => {
  const user = await requireUser();
  const { client_id, amount, status } = i;
  return supabase.from('invoices').insert({ client_id, amount, status, user_id: user.id });
};
