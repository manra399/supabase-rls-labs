import { supabase } from './client';

// New team: the create_team database function creates the team and adds the
// caller as owner in one transaction. Clients cannot insert team_members rows directly.
export async function createTeam(name) {
  const { data, error } = await supabase.rpc('create_team', { team_name: name });
  if (error) throw error;
  return data;
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
