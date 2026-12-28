import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDateTime(value?: string | null): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function severityStyles(severity?: string): string {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return 'bg-red-500/15 text-red-400 border-red-500/35';
    case 'high':
      return 'bg-orange-500/15 text-orange-400 border-orange-500/35';
    case 'moderate':
      return 'bg-amber-500/15 text-amber-400 border-amber-500/35';
    case 'low':
      return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/35';
    default:
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  }
}

export function statusStyles(status?: string): string {
  switch ((status || '').toLowerCase()) {
    case 'new':
      return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35';
    case 'investigating':
    case 'reviewing':
      return 'bg-violet-500/15 text-violet-300 border-violet-500/35';
    case 'active':
      return 'bg-red-500/15 text-red-300 border-red-500/35';
    case 'proposed':
    case 'contained':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/35';
    case 'success':
    case 'resolved':
    case 'loaded':
    case 'trained':
    case 'healthy':
    case 'configured':
    case 'available':
    case 'benign_baseline':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
    case 'false positive':
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
    case 'unavailable':
    case 'failed':
    case 'not_configured':
    case 'disabled_by_config':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    default:
      return 'bg-slate-500/15 text-slate-300 border-slate-500/30';
  }
}
