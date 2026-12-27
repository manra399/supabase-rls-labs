import { supabase, user } from './client';

// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
export const mySalaryRow = () => supabase.from('salaries').select('*').eq('employee_id', user.id);
// HR page
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');
