import { supabase, user } from './client';
import { LIMITS, ValidationError, isUuid, normalizeEmail, requireText, sanitizeText } from './validation';

// My tickets
export const myTickets = () => supabase.from('tickets').select('*').eq('user_id', user.id);
// Only these fields are written, so callers cannot set user_id or other columns.
export const newTicket = (t) => {
  const email = normalizeEmail(t?.email);
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ValidationError('Enter a valid email address.');
  return supabase.from('tickets').insert({
    user_id: user.id,
    email: email || null,
    subject: requireText(t.subject, 'Subject', LIMITS.shortText),
    body: sanitizeText(t.body, 10000) || null,
  });
};
// Search box on the My tickets page. The server matches only the caller's tickets and escapes wildcards.
export const searchTickets = (q) => supabase.rpc('search_tickets', { q: sanitizeText(q, LIMITS.shortText) });
export const deleteTicket = (id) => {
  if (!isUuid(id)) throw new ValidationError('Ticket not found.');
  return supabase.rpc('delete_ticket', { ticket_id: id });
};
