import { supabase } from './client';

// Team and owner row are created atomically server-side (see create_team migration).
export async function createTeam(name) {
  const { data, error } = await supabase.rpc('create_team', { team_name: name });
  if (error) throw error;
  return data;
}
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
