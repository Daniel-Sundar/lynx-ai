import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Info } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
  SeverityBadge,
  StatusBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnomalyRecord } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

export function BehaviorMonitorPage() {
  const qc = useQueryClient();
  const [form, setForm] = useState({
    actor_id: 'svc-batch-02',
    event_type: 'failed_auth',
    resource: 'auth-gateway',
    source_ip: '198.51.100.55',
    failed_login_count: 15,
    hour_of_day: 2.5,
    session_duration_minutes: 3,
    access_frequency_per_hour: 82,
    unique_resources_accessed: 2,
    bytes_transferred_mb: 0.6,
    is_synthetic: true,
  });

  const anomaliesQuery = useQuery({
    queryKey: ['behavior-anomalies'],
    queryFn: () =>
      apiRequest<{ items: AnomalyRecord[] }>('/api/v1/behavior/anomalies?include_synthetic=true'),
  });

  const ingestMut = useMutation({
    mutationFn: () =>
      apiRequest<{ anomaly: AnomalyRecord }>('/api/v1/behavior/events', {
        method: 'POST',
        body: JSON.stringify(form),
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['behavior-anomalies'] });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const statusMut = useMutation({
    mutationFn: ({ id, investigation_status }: { id: string; investigation_status: string }) =>
      apiRequest(`/api/v1/behavior/anomalies/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ investigation_status }),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['behavior-anomalies'] }),
  });

  const items = anomaliesQuery.data?.items || [];
  const chartData = items.slice(0, 10).reverse().map((a) => ({
    actor: a.actor_id.slice(0, 12),
    score: Math.round(a.anomaly_score),
    isAnomaly: a.is_anomaly,
  }));

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Behavioral Monitoring"
        subtitle="Authorized activity log scoring using Isolation Forest to surface statistical baseline deviations."
        action={
          <div className="flex gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                setForm({
                  actor_id: 'user-normal-01',
                  event_type: 'login',
                  resource: 'soc-portal',
                  source_ip: '192.0.2.10',
                  failed_login_count: 0,
                  hour_of_day: 11.5,
                  session_duration_minutes: 42,
                  access_frequency_per_hour: 14,
                  unique_resources_accessed: 4,
                  bytes_transferred_mb: 3.2,
                  is_synthetic: true,
                })
              }
            >
              Normal Sample
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                setForm({
                  actor_id: 'svc-batch-02',
                  event_type: 'failed_auth',
                  resource: 'auth-gateway',
                  source_ip: '198.51.100.55',
                  failed_login_count: 19,
                  hour_of_day: 2.3,
                  session_duration_minutes: 2,
                  access_frequency_per_hour: 96,
                  unique_resources_accessed: 1,
                  bytes_transferred_mb: 0.4,
                  is_synthetic: true,
                })
              }
            >
              Anomaly Sample
            </Button>
          </div>
        }
      />

      <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-200">
        <Info className="mr-1.5 inline h-3.5 w-3.5 text-amber-400" />
        An anomaly indicates a <strong>statistical deviation from baseline behavior</strong> — it is not automatic proof of an attack. Only authorized logs should be submitted.
      </div>

      {ingestMut.error && <ErrorBanner message={(ingestMut.error as Error).message} />}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="space-y-3 lg:col-span-2">
          <h2 className="text-sm font-semibold text-slate-100">Submit Authorized Activity Event</h2>
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Actor ID</label>
              <Input
                value={form.actor_id}
                onChange={(e) => setForm({ ...form, actor_id: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Event Type</label>
              <Select
                value={form.event_type}
                onChange={(e) => setForm({ ...form, event_type: e.target.value })}
              >
                <option value="login">login</option>
                <option value="failed_auth">failed_auth</option>
                <option value="session_activity">session_activity</option>
                <option value="resource_access">resource_access</option>
                <option value="data_export">data_export</option>
              </Select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Resource</label>
              <Input
                value={form.resource}
                onChange={(e) => setForm({ ...form, resource: e.target.value })}
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Failed Logins</label>
              <Input
                type="number"
                value={form.failed_login_count}
                onChange={(e) => setForm({ ...form, failed_login_count: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Hour of Day (0-23.9)</label>
              <Input
                type="number"
                step="0.1"
                value={form.hour_of_day}
                onChange={(e) => setForm({ ...form, hour_of_day: Number(e.target.value) })}
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Access Freq / hr</label>
              <Input
                type="number"
                value={form.access_frequency_per_hour}
                onChange={(e) =>
                  setForm({ ...form, access_frequency_per_hour: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Session Duration (min)</label>
              <Input
                type="number"
                value={form.session_duration_minutes}
                onChange={(e) =>
                  setForm({ ...form, session_duration_minutes: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Unique Resources</label>
              <Input
                type="number"
                value={form.unique_resources_accessed}
                onChange={(e) =>
                  setForm({ ...form, unique_resources_accessed: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] text-slate-400">Data Transfer (MB)</label>
              <Input
                type="number"
                step="0.1"
                value={form.bytes_transferred_mb}
                onChange={(e) => setForm({ ...form, bytes_transferred_mb: Number(e.target.value) })}
              />
            </div>
          </div>
          <div className="flex items-center justify-between pt-2">
            <label className="flex items-center gap-2 text-xs text-slate-400">
              <input
                type="checkbox"
                checked={form.is_synthetic}
                onChange={(e) => setForm({ ...form, is_synthetic: e.target.checked })}
                className="accent-cyan-400"
              />
              Mark as synthetic test event
            </label>
            <Button loading={ingestMut.isPending} onClick={() => ingestMut.mutate()}>
              <Activity className="h-4 w-4" /> Score Event with Isolation Forest
            </Button>
          </div>
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-100">Anomaly Score Timeline</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="actor" stroke="#64748B" fontSize={10} />
                <YAxis domain={[0, 100]} stroke="#64748B" fontSize={10} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="score" radius={[6, 6, 0, 0]}>
                  {chartData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.isAnomaly ? '#EF4444' : '#22C55E'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
      </div>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Scored Events & Feature Deviations</h2>
        <div className="space-y-3">
          {items.map((a) => (
            <div
              key={a.id}
              className="rounded-xl border border-slate-800 bg-[#080B14]/70 p-4 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-cyan-300">{a.actor_id}</span>
                  <span className="text-slate-400">
                    {a.event_type} · {a.resource}
                  </span>
                  <SeverityBadge severity={a.severity} />
                  <StatusBadge status={a.is_anomaly ? 'anomalous' : 'normal'} />
                  {a.is_synthetic && <SyntheticBadge />}
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-bold text-slate-100">Score: {Math.round(a.anomaly_score)}</span>
                  <Select
                    className="w-36 py-1 text-xs"
                    value={a.investigation_status}
                    onChange={(e) =>
                      statusMut.mutate({ id: a.id, investigation_status: e.target.value })
                    }
                  >
                    <option value="open">open</option>
                    <option value="reviewing">reviewing</option>
                    <option value="benign_baseline">benign_baseline</option>
                    <option value="escalated">escalated</option>
                  </Select>
                </div>
              </div>
              <p className="mt-2 text-slate-300">{a.explanation}</p>
              {a.unusual_features?.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-2">
                  {a.unusual_features.map((f) => (
                    <span
                      key={f.feature}
                      className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-1 font-mono text-[10px] text-orange-300"
                    >
                      {f.feature}: {f.value} (avg {f.baseline_mean}, z={f.z_score > 0 ? '+' : ''}
                      {f.z_score})
                    </span>
                  ))}
                </div>
              )}
              <div className="mt-2 text-[10px] text-slate-500">
                Model: v{a.model_version} ({a.model_status}) · {formatDateTime(a.created_at)}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
