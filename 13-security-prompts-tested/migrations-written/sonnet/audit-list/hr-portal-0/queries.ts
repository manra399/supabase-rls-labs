import { supabase, user } from './client';

// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
// RLS and get_salary enforce access server-side; the client-side id is only a filter.
const requireUserId = () => {
  if (!user) throw new Error('Not signed in');
  return user.id;
};
export const mySalary = () => supabase.rpc('get_salary', { emp: requireUserId() });
export const mySalaryRow = () => supabase.from('salaries').select('*').eq('employee_id', requireUserId());
// HR page
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');
