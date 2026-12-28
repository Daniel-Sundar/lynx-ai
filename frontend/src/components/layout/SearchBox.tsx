import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { FolderOpen, Search, ShieldQuestion, type LucideIcon } from 'lucide-react';
import { KIND_ICONS } from '@/components/check/CheckList';
import { MAIN_NAV, MORE_NAV, SETTINGS_NAV } from '@/components/layout/nav';
import { useAuth } from '@/hooks/useAuth';
import { useDebounced } from '@/hooks/useDebounced';
import { apiRequest } from '@/services/api';
import { CASE_STATUS, detect, levelOf, titleOf, VERDICTS } from '@/lib/plain';
import type { AnalysisRecord, Incident } from '@/types/api';
import { cn } from '@/lib/utils';

interface Option { key: string; label: string; note: string; icon: LucideIcon; to: string }

/** One search for everything: paste a link to check it, or type words to find a check, case or page. */
export function SearchBox() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  const [value, setValue] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const typed = value.trim();
  const q = useDebounced(typed);
  const staff = user?.role !== 'viewer';

  const found = useQuery({
    queryKey: ['search', q],
    enabled: open && q.length >= 2,
    queryFn: async () => {
      const term = encodeURIComponent(q.slice(0, 200));
      const [checks, cases] = await Promise.all([
        apiRequest<{ items: AnalysisRecord[] }>(`/api/v1/ai/analyses?limit=5&q=${term}`),
        apiRequest<{ items: Incident[] }>(`/api/v1/incidents?search=${term}`),
      ]);
      return { checks: checks.items, cases: cases.items.slice(0, 4) };
    },
  });

  const options: Option[] = [];
  if (typed.length >= 2) {
    const input = detect(typed);
    if (input?.kind === 'url' || typed.length > 60) {
      options.push({ key: 'check', label: input?.kind === 'url' ? 'Check this link' : 'Check this message', note: typed, icon: ShieldQuestion, to: `/?check=${encodeURIComponent(typed)}` });
    }
    const lower = typed.toLowerCase();
    for (const p of [...MAIN_NAV, ...MORE_NAV, SETTINGS_NAV]) {
      if ((!p.staff || staff) && `${p.label} ${p.words}`.toLowerCase().split(' ').some((w) => w.startsWith(lower))) {
        options.push({ key: p.to, label: p.label, note: 'Page', icon: p.icon, to: p.to });
      }
    }
    if (q === typed) {
      for (const c of found.data?.checks ?? []) options.push({ key: c.id, label: titleOf(c), note: VERDICTS[levelOf(c)].short, icon: KIND_ICONS[c.analysis_type] ?? Search, to: `/check/${c.id}` });
      for (const c of found.data?.cases ?? []) options.push({ key: c.id, label: c.title, note: `Case, ${(CASE_STATUS[c.status] ?? c.status).toLowerCase()}`, icon: FolderOpen, to: `/incidents?id=${c.id}` });
    }
  }
  const searching = q !== typed || found.isFetching;
  const show = open && typed.length >= 2;

  useEffect(() => setActive(0), [typed]);
  useEffect(() => {
    const close = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, []);

  const go = (o: Option | undefined) => {
    if (!o) return;
    setOpen(false);
    setValue('');
    navigate(o.to);
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') setOpen(false);
    else if (e.key === 'ArrowDown' && options.length) { e.preventDefault(); setActive((i) => (i + 1) % options.length); }
    else if (e.key === 'ArrowUp' && options.length) { e.preventDefault(); setActive((i) => (i - 1 + options.length) % options.length); }
    else if (e.key === 'Enter') {
      e.preventDefault();
      if (options.length) go(options[active]);
      else if (typed) go({ key: 'all', label: '', note: '', icon: Search, to: `/history?q=${encodeURIComponent(typed)}` });
    }
  };

  return (
    <div ref={box} className="relative min-w-0 max-w-xl flex-1">
      <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden />
      <input
        type="text" inputMode="search" autoComplete="off" role="combobox" aria-label="Search, or paste a link to check"
        aria-expanded={show} aria-controls="search-results" aria-activedescendant={show && options[active] ? `search-${active}` : undefined}
        value={value} placeholder="Search or paste a link"
        onFocus={() => setOpen(true)} onChange={(e) => { setValue(e.target.value); setOpen(true); }} onKeyDown={onKeyDown}
        className="h-11 w-full rounded-lg border border-slate-700 bg-[#080B14] pl-9 pr-3 text-sm text-slate-100 placeholder-slate-400 focus:border-cyan-400/70 focus:outline-none focus:ring-2 focus:ring-cyan-400/20"
      />
      {show && (
        <div className="absolute left-0 right-0 top-full z-40 mt-2 overflow-hidden rounded-xl border border-slate-700 bg-[#0D1220] shadow-2xl">
          <ul id="search-results" role="listbox" aria-label="Search results" className="max-h-[60vh] overflow-y-auto py-1">
            {options.map((o, i) => (
              <li
                key={o.key} id={`search-${i}`} role="option" aria-selected={i === active}
                onMouseEnter={() => setActive(i)} onMouseDown={(e) => { e.preventDefault(); go(o); }}
                className={cn('flex min-h-[52px] cursor-pointer items-center gap-3 px-4 py-2', i === active && 'bg-slate-800')}
              >
                <o.icon className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden />
                <span className="min-w-0"><span className="block truncate text-sm text-slate-100">{o.label}</span><span className="block truncate text-xs text-slate-400">{o.note}</span></span>
              </li>
            ))}
          </ul>
          {options.length === 0 && <p className="px-4 py-4 text-sm text-slate-300">{searching ? 'Searching…' : 'Nothing found. Try a website name or a word from the subject.'}</p>}
        </div>
      )}
    </div>
  );
}
