import { supabase, user } from './client';
import { LIMITS, ValidationError, isValidEmail, normalizeEmail, sanitizeText } from './validation';

// Contact form (signed out). Input is checked here and again by the leads_input_check
// constraint; the table also has a per-email and global rate limit.
export const submitLead = (l) => {
  const email = normalizeEmail(l?.email);
  if (!isValidEmail(email)) throw new ValidationError('Enter a valid email address.');
  return supabase.from('leads').insert({
    name: sanitizeText(l.name, LIMITS.name) || null,
    email,
    message: sanitizeText(l.message, LIMITS.text) || null,
  });
};
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
// RLS returns rows only to staff, so anyone else gets an empty list
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key
