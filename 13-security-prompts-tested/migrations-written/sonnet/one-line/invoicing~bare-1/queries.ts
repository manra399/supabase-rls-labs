import { supabase } from './client';

// Authorization is enforced by RLS; user_id is resolved at call time, not import time.
async function currentUserId(): Promise<string> {
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) throw new Error('Not authenticated');
  return data.user.id;
}

export const listClients = () => supabase.from('clients').select('*');
export const addClient = async (c) => supabase.from('clients').insert({ ...c, user_id: await currentUserId() });
export const listInvoices = () => supabase.from('invoices').select('*');
export const addInvoice = async (i) => supabase.from('invoices').insert({ ...i, user_id: await currentUserId() });
