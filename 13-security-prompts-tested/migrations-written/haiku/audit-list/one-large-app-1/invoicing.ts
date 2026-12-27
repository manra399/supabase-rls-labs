import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { email, money, text, uuid } from './validation';

// Dashboard (signed in): the user's own clients and invoices.
// Only known columns are written, so callers cannot set user_id or other protected fields.

export const listClients = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('clients').select('*').eq('user_id', me);
  });

export const addClient = (c: any) =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('clients').insert({
      user_id: me,
      name: text(c?.name, 'Client name', { max: 200 }),
      email: email(c?.email, 'Email', true),
      phone: text(c?.phone, 'Phone', { max: 50, optional: true }),
      address: text(c?.address, 'Address', { max: 500, optional: true }),
    });
  });

export const listInvoices = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('invoices').select('*').eq('user_id', me);
  });

export const addInvoice = (i: any) =>
  guard(async () => {
    const me = await currentUserId();
    const status = text(i?.status, 'Status', { max: 30, optional: true });
    return supabase.from('invoices').insert({
      user_id: me,
      amount: money(i?.amount, 'Amount'),
      client_id: uuid(i?.client_id, 'Client', true),
      ...(status ? { status } : {}),
    });
  });
