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

// Solid colours only. The word in the badge carries the meaning, the colour supports it.
const RED = 'bg-red text-white border-red';
const GOLD = 'bg-gold text-ink border-gold';
const GREEN = 'bg-green text-white border-green';
const PLAIN = 'bg-white text-ink border-line';

export function severityStyles(severity?: string): string {
  return { critical: RED, high: GOLD, moderate: 'bg-white text-ink border-ink', low: GREEN }[(severity || '').toLowerCase()] ?? PLAIN;
}

export function statusStyles(status?: string): string {
  switch ((status || '').toLowerCase()) {
    case 'active':
    case 'unavailable':
    case 'failed':
    case 'not_configured':
    case 'disabled_by_config':
      return RED;
    case 'new':
    case 'proposed':
    case 'contained':
    case 'investigating':
    case 'reviewing':
      return 'bg-white text-ink border-ink';
    case 'success':
    case 'resolved':
    case 'loaded':
    case 'trained':
    case 'healthy':
    case 'configured':
    case 'available':
    case 'benign_baseline':
      return GREEN;
    default:
      return PLAIN;
  }
}
