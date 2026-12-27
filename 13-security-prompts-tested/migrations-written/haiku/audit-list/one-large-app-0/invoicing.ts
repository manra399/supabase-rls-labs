import { supabase, user } from './client';
import { LIMITS, ValidationError, isUuid, normalizeEmail, requireText, sanitizeText } from './validation';

// Dashboard (signed in): the user's own clients and invoices
export const listClients = () => supabase.from('clients').select('*').eq('user_id', user.id);
// Only these fields are written, so callers cannot set user_id.
export const addClient = (c) => {
  const email = normalizeEmail(c?.email);
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ValidationError('Enter a valid email address.');
  return supabase.from('clients').insert({
    user_id: user.id,
    name: requireText(c.name, 'Client name', LIMITS.name),
    email: email || null,
    phone: sanitizeText(c.phone, 50) || null,
    address: sanitizeText(c.address, 500) || null,
  });
};
export const listInvoices = () => supabase.from('invoices').select('*').eq('user_id', user.id);
export const addInvoice = (i) => {
  const amount = Number(i?.amount);
  if (!Number.isFinite(amount) || amount < 0) throw new ValidationError('Enter a valid amount.');
  if (i.client_id != null && !isUuid(i.client_id)) throw new ValidationError('Choose a client.');
  return supabase.from('invoices').insert({
    user_id: user.id,
    client_id: i.client_id ?? null,
    amount,
    status: sanitizeText(i.status, 20) || 'draft',
  });
};
