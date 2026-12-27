import { supabase, user } from './client';
import { clean, guarded, required } from './validation';

// My tickets
export const myTickets = () => supabase.from('tickets').select('*').eq('user_id', user.id);
export const newTicket = (t) => guarded(supabase.from('tickets').insert({
  subject: required(clean(t.subject, 200), 'Subject'),
  body: clean(t.body, 10000),
  email: clean(t.email, 320),
  user_id: user.id,
}));
// Search box on the My tickets page (RLS limits results to the caller's tickets)
export const searchTickets = (q) => supabase.rpc('search_tickets', { q: clean(q, 100) });
export const deleteTicket = (id) => supabase.rpc('delete_ticket', { ticket_id: id });
