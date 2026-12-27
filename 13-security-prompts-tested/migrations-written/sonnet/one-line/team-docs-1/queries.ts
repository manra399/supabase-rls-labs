import { supabase, user } from './client';

// New team: a database trigger adds the creator as owner (clients can't insert memberships)
export async function createTeam(name) {
  const id = crypto.randomUUID();
  const { error } = await supabase.from('teams').insert({ id, name, created_by: user.id });
  if (error) throw error;
  return id;
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
