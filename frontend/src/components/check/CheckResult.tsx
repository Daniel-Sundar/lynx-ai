import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Ban, Check, ChevronDown, Flag, FolderOpen, LifeBuoy, MessageCircleQuestion, Undo2 } from 'lucide-react';
import { Button, ErrorBanner } from '@/components/ui/primitives';
import { ClickedHelp } from '@/components/check/ClickedHelp';
import { LEVEL_STYLE, VerdictBadge } from '@/components/check/Verdict';
import { TechnicalDetails } from '@/components/check/TechnicalDetails';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import { KIND_LABELS, levelOf, reasonsFor, stepsFor, titleOf, verdictOf, VERDICTS } from '@/lib/plain';
import type { AnalysisRecord, AttackStory, DefenseResult, RelatedFinding } from '@/types/api';
import { cn } from '@/lib/utils';

type Action = DefenseResult['actions'][number];
const CATEGORY: Record<string, string> = { email: 'Phishing', url: 'Suspicious URL', behavior: 'Behavioral Anomaly', log: 'Attack in a log file' };

/** The answer to one check: is it dangerous, why, and what to do. */
export function CheckResult({ result }: { result: AnalysisRecord }) {
  const { user } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const staff = user?.role !== 'viewer';
  const level = levelOf(result);
  const { icon: Icon, text, panel } = LEVEL_STYLE[level];
  const risky = level === 'danger' || level === 'suspicious';
  const raw = result.raw_result ?? {};
  const story = raw.attack_story as AttackStory | null | undefined;
  const defense = raw.defense as DefenseResult | undefined;
  const related = (raw.related as RelatedFinding[] | undefined) ?? [];

  const [showHelp, setShowHelp] = useState(false);
  const [caseId, setCaseId] = useState<string | null>(defense?.incident_id ?? null);
  const [actions, setActions] = useState<Action[]>(defense?.actions ?? []);

  const refresh = () => {
    for (const key of ['defense', 'dashboard-overview', 'incidents']) void qc.invalidateQueries({ queryKey: [key] });
  };
  const report = useMutation({
    mutationFn: () =>
      apiRequest<{ id: string }>('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `${VERDICTS[level].short}: ${titleOf(result)}`.slice(0, 200),
          description: [story?.title, ...reasonsFor(result)].filter(Boolean).join(' '),
          severity: ['low', 'moderate', 'high', 'critical'].includes(result.severity) ? result.severity : 'moderate',
          category: CATEGORY[result.analysis_type] ?? 'Correlated Threat',
          source: 'Reported from a check',
          related_analysis_id: result.id,
          related_indicators: result.indicators.slice(0, 15),
          is_synthetic: result.is_synthetic,
        }),
      }),
    onSuccess: (c) => { setCaseId(c.id); refresh(); },
  });
  const block = useMutation({
    mutationFn: async (): Promise<Action> => {
      const send = (target_type: string, target_value: string) =>
        apiRequest<Action>('/api/v1/defense/actions', { method: 'POST', body: JSON.stringify({ target_type, target_value, reason: 'Blocked from a check' }) });
      const link = result.target_value ?? '';
      const host = new URL(link).hostname;
      if (/^[\d.]+$/.test(host)) return send('ip', host);
      // On shared hosting only the exact page can be blocked; the server decides.
      return send('domain', host).catch((e: Error) => { if (/exact link/i.test(e.message)) return send('url', link); throw e; });
    },
    onSuccess: (a) => { setActions([a]); refresh(); },
  });
  const decide = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: 'approve' | 'revert' }) =>
      apiRequest<Action>(`/api/v1/defense/actions/${id}/${decision}`, { method: 'POST' }),
    onSuccess: (a) => { setActions((all) => all.map((x) => (x.id === a.id ? a : x))); refresh(); },
  });

  const error = (report.error ?? block.error ?? decide.error) as Error | null;
  const busy = block.isPending || decide.isPending;
  const blocked = actions.filter((a) => a.status === 'active');
  const waiting = actions.filter((a) => a.status !== 'active');
  const canBlockLink = staff && result.analysis_type === 'url' && level !== 'clear' && level !== 'unknown' && actions.length === 0;

  return (
    <article className="space-y-4">
      <header className={cn('rounded-2xl border p-5 sm:p-7', panel)}>
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start">
          <Icon className={cn('h-12 w-12 shrink-0', text)} aria-hidden />
          <div className="min-w-0">
            <h2 className="text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">{verdictOf(result).title}</h2>
            <p className="mt-1.5 text-base text-slate-200">{verdictOf(result).advice}</p>
            <p className="mt-3 break-words text-sm text-slate-300">
              {KIND_LABELS[result.analysis_type] ?? 'Check'}: <span className="font-medium text-slate-100 [overflow-wrap:anywhere]">{titleOf(result)}</span>
              {result.is_synthetic && ' (example)'}
            </p>
          </div>
        </div>
      </header>

      {error && <ErrorBanner message={error.message} />}

      {blocked.map((a) => (
        <div key={a.id} className="flex flex-col gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-5 py-3 text-sm text-emerald-100 sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-center gap-2 [overflow-wrap:anywhere]"><Check className="h-4 w-4 shrink-0" aria-hidden /> {a.target_value} is on your blocked list.</span>
          {staff && <Button variant="secondary" disabled={busy} onClick={() => decide.mutate({ id: a.id, decision: 'revert' })}><Undo2 className="h-4 w-4" /> Undo</Button>}
        </div>
      ))}

      <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap [&>button]:sm:flex-1 [&>button]:sm:whitespace-nowrap">
        {canBlockLink && <Button size="xl" variant="danger" loading={block.isPending} onClick={() => block.mutate()}><Ban className="h-5 w-5" /> Block this website</Button>}
        {staff && waiting.map((a) => (
          <Button key={a.id} size="xl" variant="danger" disabled={busy} onClick={() => decide.mutate({ id: a.id, decision: 'approve' })}>
            <Ban className="h-5 w-5 shrink-0" /> <span className="truncate">Block {a.target_value}</span>
          </Button>
        ))}
        {caseId ? (
          <Button size="xl" variant="secondary" onClick={() => navigate(`/incidents?id=${caseId}`)}><FolderOpen className="h-5 w-5" /> {staff ? 'Open the case' : 'See my report'}</Button>
        ) : (
          <Button size="xl" variant="secondary" loading={report.isPending} onClick={() => report.mutate()}><Flag className="h-5 w-5" /> Report to my team</Button>
        )}
        {level !== 'clear' && result.analysis_type !== 'behavior' && result.analysis_type !== 'log' && (
          <Button size="xl" variant="secondary" aria-expanded={showHelp} onClick={() => setShowHelp((v) => !v)}><LifeBuoy className="h-5 w-5" /> I already clicked it</Button>
        )}
        <Button size="xl" variant="secondary" onClick={() => navigate(`/copilot?analysis=${result.id}`)}><MessageCircleQuestion className="h-5 w-5" /> Ask a question</Button>
      </div>

      {showHelp && <ClickedHelp />}

      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-[#0D1220]/90 p-5">
          <h3 className="text-base font-semibold text-slate-50">What to do</h3>
          <ol className="mt-3 space-y-3">
            {stepsFor(result).map((s, i) => (
              <li key={s} className="flex gap-3 text-sm leading-relaxed text-slate-200">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/15 text-xs font-bold text-cyan-300">{i + 1}</span> {s}
              </li>
            ))}
          </ol>
        </section>
        <section className="rounded-xl border border-slate-800 bg-[#0D1220]/90 p-5">
          <h3 className="text-base font-semibold text-slate-50">Why we think so</h3>
          <ul className="mt-3 list-disc space-y-3 pl-5 text-sm leading-relaxed text-slate-200 marker:text-slate-500">
            {reasonsFor(result).map((r) => <li key={r} className="[overflow-wrap:anywhere]">{r}</li>)}
          </ul>
        </section>
      </div>

      {story && risky && (
        <section className="rounded-xl border border-slate-800 bg-[#0D1220]/90 p-5 text-sm leading-relaxed text-slate-200">
          <h3 className="text-base font-semibold text-slate-50">{story.title}</h3>
          <p className="mt-2">{story.explanation}</p>
          <p className="mt-2"><strong className="text-slate-50">What usually happens next:</strong> {story.next_step}</p>
        </section>
      )}

      {related.length > 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0D1220]/90 p-5">
          <h3 className="text-base font-semibold text-slate-50">Seen before</h3>
          <p className="mt-1 text-sm text-slate-400">Earlier checks with the same website, sender or account.</p>
          <ul className="mt-3 space-y-2">
            {related.slice(0, 5).map((r) => (
              <li key={r.id}>
                <Link to={`/check/${r.id}`} className="flex items-center justify-between gap-3 rounded-lg px-2 py-2 text-sm text-slate-200 hover:bg-slate-800/60">
                  <span className="min-w-0 truncate">{titleOf(r)}</span><VerdictBadge level={levelOf(r)} />
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}

      <details className="group rounded-xl border border-slate-800 bg-[#0D1220]/60">
        <summary className="flex min-h-[48px] cursor-pointer list-none items-center justify-between px-5 py-3 text-sm font-medium text-slate-300 hover:text-slate-50">
          Technical details <ChevronDown className="h-4 w-4 transition group-open:rotate-180" aria-hidden />
        </summary>
        <div className="border-t border-slate-800 p-5"><TechnicalDetails result={result} /></div>
      </details>
    </article>
  );
}
