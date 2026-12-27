import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { email, text, uuid } from './validation';

// My tickets
export const myTickets = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('tickets').select('*').eq('user_id', me);
  });

export const newTicket = (t: any) =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('tickets').insert({
      user_id: me,
      email: email(t?.email, 'Email', true),
      subject: text(t?.subject, 'Subject', { max: 200 }),
      body: text(t?.body, 'Message', { max: 10000, optional: true }),
    });
  });

// Search box on the My tickets page. The RPC returns only the caller's tickets.
export const searchTickets = (q: unknown) =>
  guard(async () => supabase.rpc('search_tickets', { q: text(q, 'Search', { max: 200 }) }));

export const deleteTicket = (id: unknown) =>
  guard(async () => supabase.rpc('delete_ticket', { ticket_id: uuid(id, 'Ticket') }));
