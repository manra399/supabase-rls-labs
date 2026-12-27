import { supabase } from './client';

// Authorization is enforced by Postgres RLS and the get_salary function.
// Never rely on the client to filter by role or by user id.

// Current user, looked up at call time so it reflects the active session.
async function currentUserId(): Promise<string> {
  const { data: { user }, error } = await supabase.auth.getUser();
  if (error || !user) throw new Error('Not signed in');
  return user.id;
}

// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
export const mySalary = async () =>
  supabase.rpc('get_salary', { emp: await currentUserId() });
export const mySalaryRow = async () =>
  supabase.from('salaries').select('*').eq('employee_id', await currentUserId());
// HR page (RLS returns rows only for users with app_metadata.role = 'hr')
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');
