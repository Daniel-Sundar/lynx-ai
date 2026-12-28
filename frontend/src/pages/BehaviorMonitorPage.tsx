import React, { useState } from 'react';
import { Link } from 'react-router-dom';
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
import type { AnomalyRecord, AttackStory, DefenseResult } from '@/types/api';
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
      apiRequest<{ anomaly: AnomalyRecord; attack_story: AttackStory | null; defense: DefenseResult }>('/api/v1/behavior/events', {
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
        title="Account activity"
        subtitle="Check whether sign-ins and downloads look normal."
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
              Normal example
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
              Unusual example
            </Button>
          </div>
        }
      />

      <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-200">
        <Info className="mr-1.5 inline h-3.5 w-3.5 text-amber-400" />
        <strong>Unusual does not always mean an attack.</strong> Only authorized logs should be submitted.
      </div>

      {(ingestMut.data?.defense.actions.length ?? 0) > 0 && (
        <Link to="/defense" className="block rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-200 hover:bg-red-500/15">
          {ingestMut.data?.attack_story?.title}: LYNX AI suggests a block. Review it in Autonomous Defense
        </Link>
      )}

      {ingestMut.error && <ErrorBanner message={(ingestMut.error as Error).message} />}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="space-y-3 lg:col-span-2">
          <h2 className="text-sm font-semibold text-slate-100">Check some activity</h2>
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="behaviormonitor-account-name" className="mb-1 block text-xs text-slate-400">Account name</label>
              <Input id="behaviormonitor-account-name"
                value={form.actor_id}
                onChange={(e) => setForm({ ...form, actor_id: e.target.value })}
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-what-happened" className="mb-1 block text-xs text-slate-400">What happened</label>
              <Select id="behaviormonitor-what-happened"
                value={form.event_type}
                onChange={(e) => setForm({ ...form, event_type: e.target.value })}
              >
                <option value="login">Sign-in</option>
                <option value="failed_auth">Failed sign-in</option>
                <option value="session_activity">General use</option>
                <option value="resource_access">Opened a file or system</option>
                <option value="data_export">Download or export</option>
              </Select>
            </div>
            <div>
              <label htmlFor="behaviormonitor-where" className="mb-1 block text-xs text-slate-400">Where</label>
              <Input id="behaviormonitor-where"
                value={form.resource}
                onChange={(e) => setForm({ ...form, resource: e.target.value })}
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-failed-sign-ins" className="mb-1 block text-xs text-slate-400">Failed sign-ins</label>
              <Input id="behaviormonitor-failed-sign-ins"
                type="number"
                value={form.failed_login_count}
                onChange={(e) => setForm({ ...form, failed_login_count: Number(e.target.value) })}
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-hour-of-the-day-to" className="mb-1 block text-xs text-slate-400">Hour of the day (0 to 23.9)</label>
              <Input id="behaviormonitor-hour-of-the-day-to"
                type="number"
                step="0.1"
                value={form.hour_of_day}
                onChange={(e) => setForm({ ...form, hour_of_day: Number(e.target.value) })}
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-actions-per-hour" className="mb-1 block text-xs text-slate-400">Actions per hour</label>
              <Input id="behaviormonitor-actions-per-hour"
                type="number"
                value={form.access_frequency_per_hour}
                onChange={(e) =>
                  setForm({ ...form, access_frequency_per_hour: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-length-in-minutes" className="mb-1 block text-xs text-slate-400">Length in minutes</label>
              <Input id="behaviormonitor-length-in-minutes"
                type="number"
                value={form.session_duration_minutes}
                onChange={(e) =>
                  setForm({ ...form, session_duration_minutes: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-files-or-systems-opened" className="mb-1 block text-xs text-slate-400">Files or systems opened</label>
              <Input id="behaviormonitor-files-or-systems-opened"
                type="number"
                value={form.unique_resources_accessed}
                onChange={(e) =>
                  setForm({ ...form, unique_resources_accessed: Number(e.target.value) })
                }
              />
            </div>
            <div>
              <label htmlFor="behaviormonitor-data-moved-mb" className="mb-1 block text-xs text-slate-400">Data moved (MB)</label>
              <Input id="behaviormonitor-data-moved-mb"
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
              This is only a test
            </label>
            <Button loading={ingestMut.isPending} onClick={() => ingestMut.mutate()}>
              <Activity className="h-4 w-4" /> Check it
            </Button>
          </div>
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-100">How unusual (0 to 100)</h2>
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
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Recent activity</h2>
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
                    <option value="open">New</option>
                    <option value="reviewing">Being checked</option>
                    <option value="benign_baseline">Normal</option>
                    <option value="escalated">Escalated</option>
                  </Select>
                </div>
              </div>
              <p className="mt-2 text-slate-300">{a.explanation}</p>
              {a.unusual_features?.length > 0 && (
                <div className="mt-2.5 flex flex-wrap gap-2">
                  {a.unusual_features.map((f) => (
                    <span
                      key={f.feature}
                      className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2 py-1 font-mono text-xs text-orange-300"
                    >
                      {f.feature}: {f.value} (avg {f.baseline_mean}, z={f.z_score > 0 ? '+' : ''}
                      {f.z_score})
                    </span>
                  ))}
                </div>
              )}
              <div className="mt-2 text-xs text-slate-400">
                Model: v{a.model_version} ({a.model_status}) · {formatDateTime(a.created_at)}
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
