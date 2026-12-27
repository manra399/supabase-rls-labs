import { supabase, user } from './client';
import { email, text } from './validation';

// My tickets
export const myTickets = () => supabase.from('tickets').select('*').eq('user_id', user.id);
export const newTicket = (t) => supabase.from('tickets').insert({
  subject: text(t.subject, 'Subject', { max: 200, required: true }),
  body: text(t.body, 'Details', { max: 10000 }),
  email: email(t.email),
  user_id: user.id,
});
// Search box on the My tickets page (the function only searches the caller's own tickets)
export const searchTickets = (q) => supabase.rpc('search_tickets', { q: text(q, 'Search', { max: 100 }) });
export const deleteTicket = (id) => supabase.rpc('delete_ticket', { ticket_id: id });
