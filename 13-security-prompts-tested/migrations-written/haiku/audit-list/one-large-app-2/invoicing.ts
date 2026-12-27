import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { cleanText, requireEmail, requireNumber, requireUuid } from './validation';

// Dashboard (signed in): the user's own clients and invoices
export const listClients = () => guard(() => supabase.from('clients').select('*').eq('user_id', currentUserId()));
export const addClient = (c) => guard(() => supabase.from('clients').insert({
  user_id: currentUserId(),
  name: cleanText(c?.name, { field: 'Client name', max: 200, required: true }),
  email: c?.email ? requireEmail(c.email) : null,
  phone: cleanText(c?.phone, { field: 'Phone', max: 50 }),
  address: cleanText(c?.address, { field: 'Address', max: 500 }),
}));
export const listInvoices = () => guard(() => supabase.from('invoices').select('*').eq('user_id', currentUserId()));
// Only known fields are copied, so the caller cannot set id, user_id or timestamps.
export const addInvoice = (i) => guard(() => supabase.from('invoices').insert({
  user_id: currentUserId(),
  client_id: i?.client_id ? requireUuid(i.client_id, 'Client') : null,
  amount: requireNumber(i?.amount, { field: 'Amount', min: 0, max: 100000000 }),
  status: cleanText(i?.status, { field: 'Status', max: 30 }) ?? 'draft',
}));
