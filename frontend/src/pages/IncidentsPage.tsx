import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { MessageSquarePlus, Plus, ShieldAlert, X } from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
  SeverityBadge,
  StatusBadge,
  SyntheticBadge,
  Textarea,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { Incident } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

const STATUSES = ['New', 'Investigating', 'Contained', 'Resolved', 'False Positive'] as const;

export function IncidentsPage() {
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [search, setSearch] = useState(params.get('q') || '');
  const [selectedId, setSelectedId] = useState<string | null>(params.get('id'));
  const [showCreate, setShowCreate] = useState(false);
  const [noteText, setNoteText] = useState('');
  const [newForm, setNewForm] = useState({
    title: '',
    description: '',
    severity: 'high' as 'low' | 'moderate' | 'high' | 'critical',
    category: 'Phishing',
    related_indicators: '',
  });

  useEffect(() => {
    const id = params.get('id');
    if (id) setSelectedId(id);
    const q = params.get('q');
    if (q) setSearch(q);
  }, [params]);

  const listQuery = useQuery({
    queryKey: ['incidents', statusFilter, severityFilter, search],
    queryFn: () => {
      const sp = new URLSearchParams();
      if (statusFilter) sp.set('status', statusFilter);
      if (severityFilter) sp.set('severity', severityFilter);
      if (search.trim()) sp.set('search', search.trim());
      return apiRequest<{ items: Incident[] }>(`/api/v1/incidents?${sp.toString()}`);
    },
  });

  const detailQuery = useQuery({
    queryKey: ['incident-detail', selectedId],
    enabled: Boolean(selectedId),
    queryFn: () => apiRequest<Incident>(`/api/v1/incidents/${selectedId}`),
  });

  const assigneesQuery = useQuery({
    queryKey: ['incident-assignees'],
    queryFn: () => apiRequest<{ items: Array<{ id: string; full_name: string; role: string }> }>('/api/v1/incidents/assignees'),
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiRequest<Incident>('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: newForm.title,
          description: newForm.description,
          severity: newForm.severity,
          category: newForm.category,
          related_indicators: newForm.related_indicators
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      }),
    onSuccess: (inc) => {
      setShowCreate(false);
      setNewForm({ title: '', description: '', severity: 'high', category: 'Phishing', related_indicators: '' });
      setSelectedId(inc.id);
      void qc.invalidateQueries({ queryKey: ['incidents'] });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const updateMut = useMutation({
    mutationFn: (payload: Record<string, string>) =>
      apiRequest<Incident>(`/api/v1/incidents/${selectedId}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['incidents'] });
      void qc.invalidateQueries({ queryKey: ['incident-detail', selectedId] });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const noteMut = useMutation({
    mutationFn: () =>
      apiRequest(`/api/v1/incidents/${selectedId}/notes`, {
        method: 'POST',
        body: JSON.stringify({ content: noteText.trim() }),
      }),
    onSuccess: () => {
      setNoteText('');
      void qc.invalidateQueries({ queryKey: ['incident-detail', selectedId] });
      void qc.invalidateQueries({ queryKey: ['incidents'] });
    },
  });

  const incidents = listQuery.data?.items || [];
  const active = detailQuery.data;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Incident Management"
        subtitle="Track, assign, triage, and audit security investigations from detection to resolution."
        action={
          <Button size="sm" onClick={() => setShowCreate(true)}>
            <Plus className="h-4 w-4" /> New Incident
          </Button>
        }
      />

      {showCreate && (
        <Card className="space-y-4 border-cyan-500/35">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Create Security Incident</h2>
            <button onClick={() => setShowCreate(false)} className="text-slate-400 hover:text-white">
              <X className="h-4 w-4" />
            </button>
          </div>
          {createMut.error && <ErrorBanner message={(createMut.error as Error).message} />}
          <div className="grid gap-3 md:grid-cols-3">
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">Title</label>
              <Input
                value={newForm.title}
                onChange={(e) => setNewForm({ ...newForm, title: e.target.value })}
                placeholder="e.g., Suspicious Credential Reset Campaign"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Severity</label>
              <Select
                value={newForm.severity}
                onChange={(e) =>
                  setNewForm({
                    ...newForm,
                    severity: e.target.value as 'low' | 'moderate' | 'high' | 'critical',
                  })
                }
              >
                <option value="low">Low</option>
                <option value="moderate">Moderate</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </Select>
            </div>
          </div>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Category</label>
              <Input
                value={newForm.category}
                onChange={(e) => setNewForm({ ...newForm, category: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">
                Related Indicators (comma-separated)
              </label>
              <Input
                value={newForm.related_indicators}
                onChange={(e) => setNewForm({ ...newForm, related_indicators: e.target.value })}
                placeholder="example.test, 198.51.100.42"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Description</label>
            <Textarea
              rows={3}
              value={newForm.description}
              onChange={(e) => setNewForm({ ...newForm, description: e.target.value })}
              placeholder="Summarize scope, evidence, and initial observations..."
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setShowCreate(false)}>
              Cancel
            </Button>
            <Button
              loading={createMut.isPending}
              disabled={newForm.title.trim().length < 3}
              onClick={() => createMut.mutate()}
            >
              Create Incident
            </Button>
          </div>
        </Card>
      )}

      {/* Filters */}
      <Card className="flex flex-wrap items-center gap-2 p-3.5">
        <Input
          placeholder="Search incidents..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="w-full sm:w-64"
        />
        <Select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="w-40">
          <option value="">All statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>
        <Select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="w-36">
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="moderate">Moderate</option>
          <option value="low">Low</option>
        </Select>
      </Card>

      <div className="grid gap-4 lg:grid-cols-5">
        <div className="space-y-2.5 lg:col-span-2">
          {incidents.length === 0 ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" />}
              title="No incidents found"
              description="Adjust filters or escalate an analysis result to create a tracked incident."
            />
          ) : (
            incidents.map((inc) => (
              <button
                key={inc.id}
                onClick={() => setSelectedId(inc.id)}
                className={`w-full rounded-xl border p-4 text-left transition ${
                  selectedId === inc.id
                    ? 'border-cyan-400/60 bg-cyan-500/10'
                    : 'border-slate-800 bg-[#0D1220]/90 hover:border-slate-700'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <div className="flex items-center gap-1.5">
                    <StatusBadge status={inc.status} />
                    <SeverityBadge severity={inc.severity} />
                  </div>
                  {inc.is_synthetic && <SyntheticBadge />}
                </div>
                <div className="mt-2 text-sm font-semibold text-slate-100">{inc.title}</div>
                <div className="mt-1 flex items-center justify-between text-[11px] text-slate-400">
                  <span>{inc.category}</span>
                  <span>{formatDateTime(inc.updated_at)}</span>
                </div>
              </button>
            ))
          )}
        </div>

        <Card className="lg:col-span-3">
          {!selectedId || !active ? (
            <EmptyState
              icon={<ShieldAlert className="h-5 w-5" />}
              title="Select an incident"
              description="Choose an incident from the queue to inspect details, update status, assign an analyst, and review the audit trail."
            />
          ) : (
            <div className="space-y-5">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge status={active.status} />
                  <SeverityBadge severity={active.severity} />
                  {active.is_synthetic && <SyntheticBadge />}
                </div>
                <h2 className="mt-2 text-lg font-bold text-slate-50">{active.title}</h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-300">{active.description}</p>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Status</label>
                  <Select
                    value={active.status}
                    onChange={(e) => updateMut.mutate({ status: e.target.value })}
                  >
                    {STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Severity</label>
                  <Select
                    value={active.severity}
                    onChange={(e) => updateMut.mutate({ severity: e.target.value })}
                  >
                    <option value="low">low</option>
                    <option value="moderate">moderate</option>
                    <option value="high">high</option>
                    <option value="critical">critical</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-[11px] text-slate-400">Assigned Analyst</label>
                  <Select
                    value={active.assigned_user_id || ''}
                    onChange={(e) => updateMut.mutate({ assigned_user_id: e.target.value })}
                  >
                    {(assigneesQuery.data?.items || []).map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.full_name}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>

              {active.related_indicators?.length > 0 && (
                <div>
                  <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Related Indicators
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {active.related_indicators.map((ind) => (
                      <Badge
                        key={ind}
                        className="border-slate-700 bg-slate-800/80 font-mono text-[10px] normal-case text-slate-200"
                      >
                        {ind}
                      </Badge>
                    ))}
                  </div>
                </div>
              )}

              {/* Notes / Audit Trail */}
              <div className="border-t border-slate-800 pt-4">
                <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  Investigation Notes & Audit Trail
                </h3>
                <div className="mb-3 max-h-60 space-y-2 overflow-y-auto pr-1">
                  {(active.notes || []).map((n) => (
                    <div
                      key={n.id}
                      className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-2.5 text-xs"
                    >
                      <div className="flex items-center justify-between text-[11px] text-slate-400">
                        <span className="font-medium text-cyan-300">{n.author_name}</span>
                        <span>{formatDateTime(n.created_at)}</span>
                      </div>
                      <p className="mt-1 text-slate-200">{n.content}</p>
                    </div>
                  ))}
                </div>
                <div className="flex gap-2">
                  <Input
                    placeholder="Add triage note or defensive finding..."
                    value={noteText}
                    onChange={(e) => setNoteText(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && noteText.trim()) noteMut.mutate();
                    }}
                  />
                  <Button
                    size="sm"
                    loading={noteMut.isPending}
                    disabled={!noteText.trim()}
                    onClick={() => noteMut.mutate()}
                  >
                    <MessageSquarePlus className="h-4 w-4" /> Add Note
                  </Button>
                </div>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
