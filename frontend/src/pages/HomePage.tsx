import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Paperclip, ShieldAlert, ShieldQuestion, X } from 'lucide-react';
import { CheckList } from '@/components/check/CheckList';
import { Button, ErrorBanner } from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import { detect } from '@/lib/plain';
import type { AnalysisRecord, DashboardOverview } from '@/types/api';
import { cn } from '@/lib/utils';

const FILE_TYPES = '.txt,.eml,.csv,.json,.log,.md';
const EXAMPLES = [
  { label: 'A fake bank message', text: 'Dear customer, your account will be blocked today. Verify your details within 2 hours: http://secure-bank-verify.top/login' },
  { label: 'A suspicious link', text: 'http://paypa1-secure-login.top/verify' },
  { label: 'A normal link', text: 'https://www.wikipedia.org/wiki/Phishing' },
];

export function HomePage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [hint, setHint] = useState('');
  const picker = useRef<HTMLInputElement>(null);
  const started = useRef<string | null>(null);

  const recent = useQuery({
    queryKey: ['checks', 'recent'],
    queryFn: () => apiRequest<{ items: AnalysisRecord[] }>('/api/v1/ai/analyses?limit=5&include_synthetic=false'),
  });
  const overview = useQuery({
    queryKey: ['dashboard-overview', true],
    queryFn: () => apiRequest<DashboardOverview>('/api/v1/dashboard/overview?include_synthetic=true'),
  });
  const waiting = user?.role === 'viewer' ? 0 : overview.data?.defense.waiting_for_review ?? 0;

  const check = useMutation({
    mutationFn: (input: string) => {
      if (file) {
        const body = new FormData();
        body.append('file', file);
        return apiRequest<AnalysisRecord>('/api/v1/ai/analyze-file', { method: 'POST', body });
      }
      const found = detect(input);
      if (!found) throw new Error('Paste a link or a message first.');
      return found.kind === 'url'
        ? apiRequest<AnalysisRecord>('/api/v1/ai/analyze-url', { method: 'POST', body: JSON.stringify({ url: found.url }) })
        : apiRequest<AnalysisRecord>('/api/v1/ai/analyze-email', {
            method: 'POST',
            body: JSON.stringify({ subject: found.subject, sender: found.sender || undefined, body: found.body }),
          });
    },
    onSuccess: (data) => {
      qc.setQueryData(['check', data.id], data);
      for (const key of ['checks', 'dashboard-overview', 'incidents', 'defense']) void qc.invalidateQueries({ queryKey: [key] });
      navigate(`/check/${data.id}`);
    },
  });

  // The search box at the top sends links here to be checked.
  const incoming = params.get('check');
  const { mutate } = check;
  useEffect(() => {
    if (!incoming) { started.current = null; return; }
    if (started.current === incoming) return;
    started.current = incoming;
    setFile(null);
    setText(incoming);
    setParams({}, { replace: true });
    mutate(incoming);
  }, [incoming, mutate, setParams]);

  const choose = (f: File | undefined) => {
    if (!f) return;
    if (!FILE_TYPES.split(',').some((ext) => f.name.toLowerCase().endsWith(ext))) setHint('LYNX AI can read saved emails, text files and security logs (.eml, .txt, .csv, .log). For a photo or PDF, copy its text and paste it here.');
    else if (f.size > 25 * 1024 * 1024) setHint('That file is too big. The limit is 25 MB.');
    else { setHint(''); setFile(f); }
  };
  const submit = () => { if (!check.isPending && (file || text.trim())) check.mutate(text); };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey || detect(text)?.kind === 'url')) { e.preventDefault(); submit(); }
  };

  return (
    <div className="mx-auto max-w-3xl space-y-8 py-2 sm:py-8">
      <div>
        <h1 className="text-3xl font-bold tracking-tight text-slate-50 sm:text-4xl">Is it safe? Check before you click.</h1>
        <p className="mt-2 text-base text-slate-300">Paste a link, an email or a text message. We never open it.</p>
      </div>

      <form
        onSubmit={(e) => { e.preventDefault(); submit(); }}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => { e.preventDefault(); setDragging(false); choose(e.dataTransfer.files[0]); }}
        className={cn('rounded-2xl border bg-[#0D1220] p-3 transition focus-within:border-cyan-400/70', dragging ? 'border-cyan-400' : 'border-slate-700')}
      >
        {file ? (
          <div className="flex min-h-[132px] items-center justify-between gap-3 px-3">
            <span className="flex min-w-0 items-center gap-3 text-base text-slate-100"><Paperclip className="h-5 w-5 shrink-0 text-cyan-400" aria-hidden /> <span className="truncate">{file.name}</span></span>
            <Button type="button" variant="ghost" onClick={() => setFile(null)}><X className="h-4 w-4" /> Remove</Button>
          </div>
        ) : (
          <textarea
            autoFocus
            aria-label="Link or message to check"
            rows={4}
            value={text}
            maxLength={30000}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Paste a link or message here"
            className="block w-full resize-y bg-transparent px-3 py-2 text-base text-slate-50 placeholder-slate-400 focus:outline-none"
          />
        )}
        <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <input ref={picker} type="file" accept={FILE_TYPES} className="hidden" onChange={(e) => { choose(e.target.files?.[0]); e.target.value = ''; }} />
          <Button type="button" size="xl" variant="ghost" onClick={() => picker.current?.click()}><Paperclip className="h-5 w-5" /> Add a file</Button>
          <Button type="submit" size="xl" className="sm:min-w-[160px]" loading={check.isPending} disabled={!file && !text.trim()}>{check.isPending ? 'Checking' : 'Check it'}</Button>
        </div>
      </form>

      {hint && <p role="alert" className="text-sm text-amber-200">{hint}</p>}
      {check.error && <ErrorBanner message={(check.error as Error).message} />}

      {waiting > 0 && (
        <Link to="/defense" className="flex min-h-[56px] items-center gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm font-medium text-amber-100 hover:bg-amber-500/15">
          <ShieldAlert className="h-5 w-5 shrink-0" aria-hidden />
          <span className="flex-1">{waiting === 1 ? '1 block needs your decision' : `${waiting} blocks need your decision`}</span>
          <ArrowRight className="h-4 w-4" aria-hidden />
        </Link>
      )}

      {recent.data && (recent.data.items.length > 0 ? (
        <section>
          <div className="mb-3 flex items-baseline justify-between">
            <h2 className="text-lg font-semibold text-slate-100">Recent checks</h2>
            <Link to="/history" className="text-sm font-medium text-cyan-400 hover:underline">See all</Link>
          </div>
          <CheckList items={recent.data.items} />
        </section>
      ) : (
        <section>
          <h2 className="flex items-center gap-2 text-base font-semibold text-slate-100"><ShieldQuestion className="h-5 w-5 text-cyan-400" aria-hidden /> Not sure how it works? Try one of these</h2>
          <div className="mt-3 flex flex-wrap gap-2">
            {EXAMPLES.map((ex) => <Button key={ex.label} variant="secondary" size="lg" onClick={() => { setFile(null); setText(ex.text); }}>{ex.label}</Button>)}
          </div>
        </section>
      ))}
    </div>
  );
}
