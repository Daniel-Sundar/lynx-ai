import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { CheckList } from '@/components/check/CheckList';
import { Button, ErrorBanner, Input } from '@/components/ui/primitives';
import { useDebounced } from '@/hooks/useDebounced';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';
import { cn } from '@/lib/utils';

const LEVELS = [
  { key: '', label: 'All' }, { key: 'danger', label: 'Dangerous or suspicious' }, { key: 'careful', label: 'Be careful' }, { key: 'clear', label: 'No warning signs' },
];

export function HistoryPage() {
  const [params] = useSearchParams();
  const [search, setSearch] = useState(params.get('q') ?? '');
  const [level, setLevel] = useState('');
  const [examples, setExamples] = useState(false);
  const [limit, setLimit] = useState(20);
  const q = useDebounced(search.trim());
  useEffect(() => setSearch(params.get('q') ?? ''), [params]);

  const { data, error } = useQuery({
    queryKey: ['checks', q, level, examples, limit],
    placeholderData: keepPreviousData,
    queryFn: () => {
      const sp = new URLSearchParams({ q, limit: String(limit), include_synthetic: String(examples) });
      if (level) sp.set('level', level);
      return apiRequest<{ items: AnalysisRecord[]; total: number }>(`/api/v1/ai/analyses?${sp}`);
    },
  });
  const filtered = Boolean(q || level);

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <h1 className="text-2xl font-bold tracking-tight text-slate-50">History</h1>
      <div className="relative">
        <Search className="pointer-events-none absolute left-4 top-1/2 h-5 w-5 -translate-y-1/2 text-slate-400" aria-hidden />
        <Input type="search" aria-label="Search past checks" placeholder="Search by website, subject or sender" value={search} onChange={(e) => setSearch(e.target.value)} className="min-h-[48px] pl-12 text-base" />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {LEVELS.map((l) => (
          <button
            key={l.key} type="button" aria-pressed={level === l.key} onClick={() => setLevel(l.key)}
            className={cn('min-h-[40px] rounded-full border px-4 text-sm font-medium transition', level === l.key ? 'border-cyan-400 bg-cyan-500/15 text-cyan-200' : 'border-slate-700 text-slate-300 hover:border-slate-500')}
          >{l.label}</button>
        ))}
        <label className="flex min-h-[40px] items-center gap-2 px-2 text-sm text-slate-300">
          <input type="checkbox" checked={examples} onChange={(e) => setExamples(e.target.checked)} className="h-4 w-4 accent-cyan-400" /> Show examples
        </label>
      </div>
      {error && <ErrorBanner message={(error as Error).message} />}
      {data && (data.items.length > 0 ? (
        <>
          <CheckList items={data.items} />
          {data.total > data.items.length && limit < 200 && <Button variant="secondary" size="lg" onClick={() => setLimit((n) => Math.min(200, n + 40))}>Show more</Button>}
        </>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-700 px-6 py-12 text-center">
          <p className="text-base font-medium text-slate-100">{filtered ? 'Nothing matches that' : 'You have not checked anything yet'}</p>
          {filtered
            ? <Button variant="secondary" className="mt-4" onClick={() => { setSearch(''); setLevel(''); }}>Clear search</Button>
            : <Link to="/" className="mt-3 inline-block text-sm font-medium text-cyan-400 hover:underline">Check a link or message</Link>}
        </div>
      ))}
    </div>
  );
}
