import { Link } from 'react-router-dom';
import { ChevronRight, FileText, Link2, Mail, Layers, ScrollText, UserRound, type LucideIcon } from 'lucide-react';
import { VerdictBadge } from '@/components/check/Verdict';
import { KIND_LABELS, levelOf, titleOf } from '@/lib/plain';
import type { AnalysisRecord } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

export const KIND_ICONS: Record<string, LucideIcon> = { url: Link2, email: Mail, file: FileText, behavior: UserRound, combined: Layers, log: ScrollText };

export function CheckList({ items }: { items: AnalysisRecord[] }) {
  return (
    <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line bg-white">
      {items.map((item) => {
        const Icon = KIND_ICONS[item.analysis_type] ?? FileText;
        return (
          <li key={item.id}>
            <Link to={`/check/${item.id}`} className="flex min-h-[64px] items-center gap-3 px-4 py-3 transition hover:bg-mist focus-visible:bg-mist">
              <Icon className="hidden h-5 w-5 shrink-0 text-muted sm:block" aria-hidden />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium text-ink">{titleOf(item)}</span>
                <span className="block text-xs text-muted">
                  {KIND_LABELS[item.analysis_type] ?? 'Check'} · {formatDateTime(item.created_at)}{item.is_synthetic && ' · Example'}
                </span>
              </span>
              <VerdictBadge level={levelOf(item)} />
              <ChevronRight className="hidden h-4 w-4 shrink-0 text-muted sm:block" aria-hidden />
            </Link>
          </li>
        );
      })}
    </ul>
  );
}
