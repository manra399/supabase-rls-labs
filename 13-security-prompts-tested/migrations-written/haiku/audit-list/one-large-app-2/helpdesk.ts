import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { cleanText, requireEmail, requireUuid } from './validation';

// My tickets
export const myTickets = () => guard(() => supabase.from('tickets').select('*').eq('user_id', currentUserId()));
export const newTicket = (t) => guard(() => supabase.from('tickets').insert({
  user_id: currentUserId(),
  subject: cleanText(t?.subject, { field: 'Subject', max: 200, required: true }),
  body: cleanText(t?.body, { field: 'Message', max: 10000 }),
  email: t?.email ? requireEmail(t.email) : null,
}));
// Search box on the My tickets page. The database returns only the caller's tickets.
export const searchTickets = (q) => guard(() => supabase.rpc('search_tickets', {
  q: cleanText(q, { field: 'Search', max: 100 }) ?? '',
}));
export const deleteTicket = (id) => guard(() => supabase.rpc('delete_ticket', { ticket_id: requireUuid(id, 'Ticket') }));
