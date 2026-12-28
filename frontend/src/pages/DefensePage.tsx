import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Ban, Check, RotateCcw, ShieldCheck, X } from 'lucide-react';
import {
  Button, Card, EmptyState, ErrorBanner, Input, SectionHeader, Select, StatusBadge,
} from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import type { DefenseOverview } from '@/types/api';
import { cn, formatDateTime } from '@/lib/utils';

const MODES = [
  { key: 'auto', title: 'Automatic', text: 'Block clearly dangerous websites right away. Ask about the rest.' },
  { key: 'approve', title: 'Ask first', text: 'Never block anything until someone approves it.' },
  { key: 'off', title: 'Off', text: 'Only show results. Do not block or open cases.' },
] as const;

const FILTERS = [
  { key: 'proposed', label: 'Waiting for you' },
  { key: 'active', label: 'Blocked' },
  { key: 'reverted', label: 'Unblocked' },
  { key: 'dismissed', label: 'Ignored' },
] as const;

const TARGET_LABELS: Record<string, string> = {
  domain: 'Website', url: 'Exact link', ip: 'IP address', email: 'Sender', account: 'Account',
};

const STATUS_LABELS: Record<string, string> = { proposed: 'Waiting', active: 'Blocked', reverted: 'Unblocked', dismissed: 'Ignored' };

export function DefensePage() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const isAdmin = user?.role === 'admin';
  const [filter, setFilter] = useState<string>('proposed');
  const [form, setForm] = useState({ target_type: 'domain', target_value: '' });

  const query = useQuery({
    queryKey: ['defense', filter],
    queryFn: () => apiRequest<DefenseOverview>(`/api/v1/defense?status=${filter}`),
  });
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['defense'] });
    void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
  };
  const policyMut = useMutation({
    mutationFn: (mode: string) =>
      apiRequest('/api/v1/defense/policy', { method: 'PATCH', body: JSON.stringify({ mode }) }),
    onSuccess: refresh,
  });
  const decideMut = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: string }) =>
      apiRequest(`/api/v1/defense/actions/${id}/${decision}`, { method: 'POST' }),
    onSuccess: refresh,
  });
  const blockMut = useMutation({
    mutationFn: () => apiRequest('/api/v1/defense/actions', { method: 'POST', body: JSON.stringify(form) }),
    onSuccess: () => {
      setForm({ ...form, target_value: '' });
      setFilter('active');
      refresh();
    },
  });

  const data = query.data;
  const error = query.error || policyMut.error || decideMut.error || blockMut.error;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Blocked sites"
        subtitle="Dangerous websites LYNX AI has blocked, and ones waiting for your decision. You can undo any block."
      />
      {error && <ErrorBanner message={(error as Error).message} />}

      <Card>
        <div className="mb-4 flex flex-wrap gap-2">
          {FILTERS.map((f) => (
            <button
              key={f.key}
              type="button"
              aria-pressed={filter === f.key}
              onClick={() => setFilter(f.key)}
              className={cn(
                'min-h-[40px] rounded-full border px-4 text-sm font-medium',
                filter === f.key ? 'border-cyan-500/50 bg-cyan-500/10 text-cyan-300' : 'border-slate-800 text-slate-400 hover:text-slate-100',
              )}
            >
              {f.label} ({data?.counts[f.key] ?? 0})
            </button>
          ))}
        </div>

        {data && data.items.length === 0 && (
          <EmptyState icon={<ShieldCheck className="h-5 w-5" />} title="Nothing here" description="Sites appear here when a check finds something dangerous." />
        )}
        <ul className="divide-y divide-slate-800/70">
          {data?.items.map((a) => (
            <li key={a.id} className="flex flex-col gap-3 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs text-slate-400">{TARGET_LABELS[a.target_type] ?? a.target_type}</span>
                  <span className="break-all font-mono text-sm text-slate-100">{a.target_value}</span>
                  <StatusBadge status={a.status} label={STATUS_LABELS[a.status]} />
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  {a.reason}
                                    {a.decided_by && ` · by ${a.decided_by}`} · {formatDateTime(a.updated_at)}
                  {a.incident_id && (
                    <> · <Link className="text-cyan-400 hover:underline" to={`/incidents?id=${a.incident_id}`}>Open the case</Link></>
                  )}
                </p>
              </div>
              <div className="flex shrink-0 gap-2">
                {a.status !== 'active' && (
                  <Button size="lg" variant="danger" disabled={decideMut.isPending} onClick={() => decideMut.mutate({ id: a.id, decision: 'approve' })}>
                    <Check className="h-3.5 w-3.5" /> Block
                  </Button>
                )}
                {a.status === 'proposed' && (
                  <Button size="lg" variant="secondary" disabled={decideMut.isPending} onClick={() => decideMut.mutate({ id: a.id, decision: 'dismiss' })}>
                    <X className="h-3.5 w-3.5" /> Ignore
                  </Button>
                )}
                {a.status === 'active' && (
                  <Button size="lg" variant="secondary" disabled={decideMut.isPending} onClick={() => decideMut.mutate({ id: a.id, decision: 'revert' })}>
                    <RotateCcw className="h-3.5 w-3.5" /> Unblock
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      </Card>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Block something yourself</h2>
        <form
          className="flex flex-col gap-3 sm:flex-row"
          onSubmit={(e) => {
            e.preventDefault();
            if (form.target_value.trim()) blockMut.mutate();
          }}
        >
          <Select aria-label="Type" className="sm:w-40" value={form.target_type} onChange={(e) => setForm({ ...form, target_type: e.target.value })}>
            {Object.entries(TARGET_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          <Input aria-label="Value to block" placeholder="bad-site.example" value={form.target_value} onChange={(e) => setForm({ ...form, target_value: e.target.value })} />
          <Button type="submit" variant="danger" loading={blockMut.isPending} disabled={!form.target_value.trim()}>
            <Ban className="h-4 w-4" /> Block
          </Button>
        </form>
      </Card>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-100">When LYNX AI finds something dangerous</h2>
        <div className="grid gap-3 md:grid-cols-3" role="radiogroup" aria-label="Response mode">
          {MODES.map((m) => {
            const active = data?.policy.mode === m.key;
            return (
              <button
                key={m.key}
                type="button"
                role="radio"
                aria-checked={active}
                disabled={!isAdmin || policyMut.isPending}
                onClick={() => policyMut.mutate(m.key)}
                className={cn(
                  'rounded-lg border p-3 text-left transition disabled:cursor-not-allowed',
                  active ? 'border-cyan-500/60 bg-cyan-500/10' : 'border-slate-800 bg-[#080B14]/70 enabled:hover:border-slate-600',
                )}
              >
                <span className={cn('text-sm font-semibold', active ? 'text-cyan-300' : 'text-slate-200')}>{m.title}</span>
                <span className="mt-1 block text-xs text-slate-400">{m.text}</span>
              </button>
            );
          })}
        </div>
        <p className="mt-3 text-xs text-slate-400">
          {!isAdmin && 'Only an administrator can change this. '}
          Well-known websites are never blocked. People and accounts are only blocked when someone approves it.
        </p>
      </Card>

      <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-200">
        This list works inside LYNX AI. To stop people opening these sites on your network, your administrator needs to
        connect it to your DNS filter or firewall.{' '}
        {data?.feed_enabled
          ? 'The feed is on, at /api/v1/defense/feed/hosts (also /domains and /ips) with your feed token.'
          : 'The feed is off. Set BLOCKLIST_FEED_TOKEN on the server to turn it on.'}
      </div>
    </div>
  );
}
