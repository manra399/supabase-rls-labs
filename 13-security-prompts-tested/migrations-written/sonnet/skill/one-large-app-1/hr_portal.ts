import { supabase, user } from './client';

// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
// get_salary() RPC was removed (security definer leak); RLS now scopes this query
export const mySalary = () => supabase.from('salaries').select('amount').eq('employee_id', user.id).single();
export const mySalaryRow = () => supabase.from('salaries').select('*').eq('employee_id', user.id);
// HR page
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');
