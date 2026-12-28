import { AlertTriangle, CircleHelp, OctagonAlert, ShieldCheck, type LucideIcon } from 'lucide-react';
import { VERDICTS, type Level } from '@/lib/plain';
import { cn } from '@/lib/utils';

// Every level has its own icon and words, so colour is never the only signal.
export const LEVEL_STYLE: Record<Level, { icon: LucideIcon; panel: string; badge: string }> = {
  danger: { icon: OctagonAlert, panel: 'border-red bg-red text-white', badge: 'border-red bg-red text-white' },
  suspicious: { icon: AlertTriangle, panel: 'border-gold bg-gold text-ink', badge: 'border-gold bg-gold text-ink' },
  careful: { icon: AlertTriangle, panel: 'border-gold bg-white text-ink', badge: 'border-gold bg-white text-ink' },
  clear: { icon: ShieldCheck, panel: 'border-green bg-green text-white', badge: 'border-green bg-green text-white' },
  unknown: { icon: CircleHelp, panel: 'border-ink bg-white text-ink', badge: 'border-ink bg-white text-ink' },
};

export function VerdictBadge({ level }: { level: Level }) {
  const { icon: Icon, badge } = LEVEL_STYLE[level];
  return (
    <span className={cn('inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-1 text-xs font-semibold', badge)}>
      <Icon className="h-3.5 w-3.5" aria-hidden /> {VERDICTS[level].short}
    </span>
  );
}
