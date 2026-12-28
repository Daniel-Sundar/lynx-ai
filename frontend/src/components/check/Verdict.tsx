import { AlertTriangle, CircleHelp, OctagonAlert, ShieldCheck, type LucideIcon } from 'lucide-react';
import { VERDICTS, type Level } from '@/lib/plain';
import { cn } from '@/lib/utils';

// Every level has its own icon and words, so colour is never the only signal.
export const LEVEL_STYLE: Record<Level, { icon: LucideIcon; text: string; panel: string; badge: string }> = {
  danger: { icon: OctagonAlert, text: 'text-red-400', panel: 'border-red-500/50 bg-red-500/10', badge: 'border-red-500/40 bg-red-500/15 text-red-300' },
  suspicious: { icon: AlertTriangle, text: 'text-orange-400', panel: 'border-orange-500/50 bg-orange-500/10', badge: 'border-orange-500/40 bg-orange-500/15 text-orange-300' },
  careful: { icon: AlertTriangle, text: 'text-amber-300', panel: 'border-amber-500/40 bg-amber-500/10', badge: 'border-amber-500/40 bg-amber-500/15 text-amber-200' },
  clear: { icon: ShieldCheck, text: 'text-emerald-400', panel: 'border-emerald-500/40 bg-emerald-500/10', badge: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300' },
  unknown: { icon: CircleHelp, text: 'text-slate-300', panel: 'border-slate-600 bg-slate-800/50', badge: 'border-slate-600 bg-slate-800 text-slate-200' },
};

export function VerdictBadge({ level }: { level: Level }) {
  const { icon: Icon, badge } = LEVEL_STYLE[level];
  return (
    <span className={cn('inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-xs font-semibold', badge)}>
      <Icon className="h-3.5 w-3.5" aria-hidden /> {VERDICTS[level].short}
    </span>
  );
}
