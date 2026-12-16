import * as React from 'react';
import { cn } from '@/lib/utils';

interface AlertProps extends React.HTMLAttributes<HTMLDivElement> {
  variant?: 'error' | 'success' | 'info';
}

export function Alert({ className, variant = 'info', ...props }: AlertProps) {
  const styles = {
    error: 'border-red-500/30 bg-red-500/10 text-red-400 dark:text-red-300',
    success: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
    info: 'border-[var(--border)] bg-[var(--muted)] text-[var(--muted-foreground)]',
  }[variant];

  return (
    <div
      role="alert"
      className={cn('rounded-lg border px-3.5 py-2.5 text-xs leading-relaxed', styles, className)}
      {...props}
    />
  );
}
