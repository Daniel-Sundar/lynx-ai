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
    <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-50">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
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
    primary:
      'bg-cyan-400 text-slate-950 font-semibold hover:bg-cyan-300',
    secondary:
      'bg-slate-800/80 text-slate-100 border border-slate-700 hover:bg-slate-700/80 hover:border-cyan-500/40',
    ghost: 'bg-transparent text-slate-300 hover:bg-slate-800/70 hover:text-slate-50',
    danger: 'bg-red-500/15 text-red-400 border border-red-500/35 hover:bg-red-500/25',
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
        'inline-flex items-center justify-center gap-2 rounded-lg transition-all focus:outline-none focus:ring-2 focus:ring-cyan-400/60 disabled:cursor-not-allowed disabled:opacity-50',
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
    <Badge className="border-amber-500/30 bg-amber-500/10 text-amber-300">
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
      'w-full rounded-lg border border-slate-700/80 bg-[#080B14]/80 px-3.5 py-2 text-sm text-slate-100 placeholder-slate-500 transition focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/20',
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
      'w-full rounded-lg border border-slate-700/80 bg-[#080B14]/80 px-3.5 py-2.5 text-sm text-slate-100 placeholder-slate-500 transition focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/20',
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
      'w-full rounded-lg border border-slate-700/80 bg-[#080B14] px-3 py-2 text-sm text-slate-100 focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/20',
      className,
    )}
    {...props}
  >
    {children}
  </select>
));
Select.displayName = 'Select';

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-lg bg-slate-800/70', className)} />;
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
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/70 bg-slate-900/40 px-6 py-12 text-center">
      <div className="mb-3 rounded-xl bg-slate-800/80 p-3 text-cyan-400">{icon}</div>
      <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

export function RiskGauge({ score }: { score: number | null | undefined }) {
  const numeric = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : null;
  const color =
    numeric === null
      ? '#64748B'
      : numeric >= 75
        ? '#EF4444'
        : numeric >= 50
          ? '#F97316'
          : numeric >= 25
            ? '#F59E0B'
            : '#22C55E';
  const r = 36;
  const circ = 2 * Math.PI * r;
  const offset = numeric === null ? circ : circ - (numeric / 100) * circ;

  return (
    <div className="relative flex h-24 w-24 items-center justify-center">
      <svg className="-rotate-90" width="92" height="92" viewBox="0 0 92 92">
        <circle cx="46" cy="46" r={r} stroke="#1E293B" strokeWidth="8" fill="none" />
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
        <div className="text-xl font-bold text-slate-50">{numeric === null ? 'N/A' : Math.round(numeric)}</div>
        <div className="text-xs uppercase tracking-wider text-slate-400">Risk</div>
      </div>
    </div>
  );
}
