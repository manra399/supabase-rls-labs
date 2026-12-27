import { supabase, user } from './client';
import { email, text } from './validation';

// Contact form (signed out). Validated here and by DB constraints; rate limited by a DB trigger.
export const submitLead = (l) => supabase.from('leads').insert({
  name: text(l.name, 'Name', { max: 200 }),
  email: email(l.email),
  message: text(l.message, 'Message', { max: 5000 }),
});
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => !!user && !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
// RLS restricts this to staff
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key
