import React from 'react';
import { cn, severityStyles, statusStyles } from '@/lib/utils';
import { AlertTriangle, FlaskConical, Loader2 } from 'lucide-react';

export function Card({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={cn('lynx-card rounded-xl p-5', className)}>{children}</div>;
}

export function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="mb-5 flex flex-col gap-3 rounded-xl border-b-[10px] border-gold bg-red p-5 text-white sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm">{subtitle}</p>}
      </div>
      {action && <div className="flex items-center gap-2">{action}</div>}
    </div>
  );
}

export function Button({
  className,
  variant = 'primary',
  size = 'md',
  loading = false,
  disabled,
  children,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
  size?: 'sm' | 'md' | 'lg' | 'xl';
  loading?: boolean;
}) {
  const variants = {
    primary: 'border border-gold bg-gold font-semibold text-ink hover:border-ink',
    secondary: 'border border-green bg-white text-green hover:bg-green hover:text-white',
    ghost: 'border border-transparent bg-transparent text-ink hover:border-line hover:bg-mist',
    danger: 'border border-red bg-red text-white hover:border-ink',
  };
  const sizes = {
    sm: 'px-3 py-1.5 text-xs',
    md: 'px-4 py-2 text-sm',
    lg: 'px-5 py-2.5 text-sm',
    xl: 'min-h-[48px] min-w-0 px-5 py-2.5 text-sm font-semibold',
  };
  return (
    <button
      disabled={disabled || loading}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-lg transition-all focus:outline-none focus-visible:ring-2 focus-visible:ring-ink focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50',
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" />}
      {children}
    </button>
  );
}

export function Badge({
  children,
  className,
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold capitalize',
        className,
      )}
    >
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge className={severityStyles(severity)}>{severity}</Badge>;
}

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  return <Badge className={statusStyles(status)}>{label ?? status.replace(/_/g, ' ')}</Badge>;
}

export function SyntheticBadge() {
  return (
    <Badge className="border-gold bg-white text-ink">
      <FlaskConical className="h-3 w-3" /> Example
    </Badge>
  );
}

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      'w-full rounded-lg border border-line bg-white px-3.5 py-2 text-sm text-ink placeholder-muted transition focus:border-green focus:outline-none focus:ring-2 focus:ring-green',
      className,
    )}
    {...props}
  />
));
Input.displayName = 'Input';

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      'w-full rounded-lg border border-line bg-white px-3.5 py-2.5 text-sm text-ink placeholder-muted transition focus:border-green focus:outline-none focus:ring-2 focus:ring-green',
      className,
    )}
    {...props}
  />
));
Textarea.displayName = 'Textarea';

export const Select = React.forwardRef<
  HTMLSelectElement,
  React.SelectHTMLAttributes<HTMLSelectElement>
>(({ className, children, ...props }, ref) => (
  <select
    ref={ref}
    className={cn(
      'w-full rounded-lg border border-line bg-white px-3 py-2 text-sm text-ink focus:border-green focus:outline-none focus:ring-2 focus:ring-green',
      className,
    )}
    {...props}
  >
    {children}
  </select>
));
Select.displayName = 'Select';

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-lg bg-mist', className)} />;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line bg-white px-6 py-12 text-center">
      <div className="mb-3 rounded-xl bg-gold p-3 text-ink">{icon}</div>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-muted">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div role="alert" className="flex items-start gap-2.5 rounded-lg bg-red px-4 py-3 text-sm font-medium text-white">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

export function RiskGauge({ score }: { score: number | null | undefined }) {
  const numeric = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : null;
  const color =
    numeric === null
      ? '#5B625D'
      : numeric >= 75
        ? '#B3202A'
        : numeric >= 50
          ? '#E0A92E'
          : numeric >= 25
            ? '#E0A92E'
            : '#0F6B3F';
  const r = 36;
  const circ = 2 * Math.PI * r;
  const offset = numeric === null ? circ : circ - (numeric / 100) * circ;

  return (
    <div className="relative flex h-24 w-24 items-center justify-center">
      <svg className="-rotate-90" width="92" height="92" viewBox="0 0 92 92">
        <circle cx="46" cy="46" r={r} stroke="#DDDFDA" strokeWidth="8" fill="none" />
        <circle
          cx="46"
          cy="46"
          r={r}
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          fill="none"
          className="transition-all duration-700"
        />
      </svg>
      <div className="absolute text-center">
        <div className="text-xl font-bold text-ink">{numeric === null ? 'N/A' : Math.round(numeric)}</div>
        <div className="text-xs uppercase tracking-wider text-muted">Risk</div>
      </div>
    </div>
  );
}
