import React, { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ChevronDown, Cpu, KeyRound, ShieldCheck } from 'lucide-react';
import {
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  StatusBadge,
} from '@/components/ui/primitives';
import { TEXT_SIZES, useTextSize } from '@/hooks/useTextSize';
import { UsersCard } from '@/components/settings/UsersCard';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import { formatDateTime } from '@/lib/utils';

interface ProviderResp {
  copilot_mode: string;
  llm_providers: Array<{ name: string; display_name: string; configured: boolean; model?: string; status: string }>;
  threat_intel_sources: Array<{ source: string; display_name: string; status: string; api_key_configured: boolean }>;
  risk_weights: Record<string, number>;
  security: Record<string, string | number | boolean>;
}

interface MetricsResp {
  generated_at?: string;
  models: Record<
    string,
    {
      status: string;
      dataset_name?: string;
      is_synthetic_benchmark?: boolean;
      test_metrics?: Record<string, number>;
      ablation_without_is_https?: Record<string, number>;
      known_limitations?: string[];
    }
  >;
}

export function SettingsPage() {
  const { user, refreshUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [department, setDepartment] = useState(user?.department || '');
  const [notifications, setNotifications] = useState(Boolean(user?.notifications_enabled));
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const providersQuery = useQuery({
    queryKey: ['settings-providers'],
    queryFn: () => apiRequest<ProviderResp>('/api/v1/settings/providers'),
  });

  const metricsQuery = useQuery({
    queryKey: ['ai-metrics'],
    queryFn: () => apiRequest<MetricsResp>('/api/v1/ai/models/metrics'),
  });

  const auditQuery = useQuery({
    queryKey: ['audit-logs'],
    enabled: user?.role === 'admin' || user?.role === 'analyst',
    queryFn: () =>
      apiRequest<{
        items: Array<{ id: string; action: string; user_email?: string; status: string; created_at?: string }>;
      }>('/api/v1/settings/audit-logs?limit=20'),
  });

  const saveMut = useMutation({
    mutationFn: () =>
      apiRequest('/api/v1/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({
          full_name: fullName.trim(),
          department: department.trim(),
          notifications_enabled: notifications,
        }),
      }),
    onSuccess: async () => {
      await refreshUser();
      setSavedMsg('Saved.');
      setTimeout(() => setSavedMsg(null), 3000);
    },
  });

  const { size, setSize } = useTextSize();

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Settings"
        subtitle="Your details and how LYNX AI looks."
      />

      {saveMut.error && <ErrorBanner message={(saveMut.error as Error).message} />}

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Profile */}
        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">Your details</h2>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="settings-name" className="mb-1 block text-xs text-slate-400">Name</label>
              <Input id="settings-name" value={fullName} onChange={(e) => setFullName(e.target.value)} />
            </div>
            <div>
              <label htmlFor="settings-department" className="mb-1 block text-xs text-slate-400">Department</label>
              <Input id="settings-department" value={department} onChange={(e) => setDepartment(e.target.value)} />
            </div>
          </div>
          <div className="text-xs text-slate-400">
            Email: <span className="font-mono text-slate-200">{user?.email}</span> · Role:{' '}
            <span className="font-semibold uppercase text-cyan-400">{user?.role}</span>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={notifications}
              onChange={(e) => setNotifications(e.target.checked)}
              className="accent-cyan-400"
            />
            Tell me about serious warnings
          </label>
          <div className="flex items-center gap-3">
            <Button size="sm" loading={saveMut.isPending} onClick={() => saveMut.mutate()}>
              Save
            </Button>
            {savedMsg && <span className="text-xs text-emerald-400">{savedMsg}</span>}
          </div>
        </Card>

        <Card className="space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">Text size</h2>
          <div className="flex flex-wrap gap-2" role="group" aria-label="Text size">
            {TEXT_SIZES.map((t) => (
              <Button key={t.key} size="lg" variant={size === t.key ? 'primary' : 'secondary'} aria-pressed={size === t.key} onClick={() => setSize(t.key)}>{t.label}</Button>
            ))}
          </div>
          <p className="text-sm text-slate-400">Saved on this device.</p>
        </Card>
      </div>

      {user?.role === 'admin' && <UsersCard />}

      <details className="group rounded-xl border border-slate-800 bg-[#0D1220]/60">
        <summary className="flex min-h-[48px] cursor-pointer list-none items-center justify-between px-5 py-3 text-sm font-medium text-slate-300 hover:text-slate-50">
          Technical information <ChevronDown className="h-4 w-4 transition group-open:rotate-180" aria-hidden />
        </summary>
        <div className="space-y-6 border-t border-slate-800 p-5">
        {/* Security controls */}
        <Card className="space-y-3">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100">Security Controls & Risk Weights</h2>
          </div>
          <div className="space-y-1.5 text-xs">
            {Object.entries(providersQuery.data?.security || {}).map(([k, v]) => (
              <div key={k} className="flex items-center justify-between border-b border-slate-800/60 py-1.5">
                <span className="capitalize text-slate-400">{k.replace(/_/g, ' ')}</span>
                <span className="font-mono text-slate-200">{String(v)}</span>
              </div>
            ))}
          </div>
          <div className="pt-2">
            <div className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Risk Engine Weights (re-normalized for available signals)
            </div>
            <div className="grid grid-cols-4 gap-2 text-center text-xs">
              {Object.entries(providersQuery.data?.risk_weights || {}).map(([k, v]) => (
                <div key={k} className="rounded-lg border border-slate-800 bg-[#080B14]/70 py-2">
                  <div className="font-mono text-xs uppercase text-slate-400">{k}</div>
                  <div className="font-bold text-cyan-300">{Math.round(v * 100)}%</div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      {/* Providers (No secrets exposed) */}
      <Card className="space-y-4">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-cyan-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            External AI & Threat-Intel Provider Status
          </h2>
        </div>
        <p className="text-xs text-slate-400">
          API keys stay strictly in backend environment variables (`backend/.env`) and are never exposed to the browser. Active Copilot mode:{' '}
          <span className="font-mono text-cyan-300">{providersQuery.data?.copilot_mode}</span>
        </p>
        <div className="grid gap-3 md:grid-cols-3">
          {(providersQuery.data?.llm_providers || []).map((p) => (
            <div key={p.name} className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-100">{p.display_name}</span>
                <StatusBadge status={p.status} />
              </div>
              <div className="mt-1 font-mono text-xs text-slate-400">{p.model || '—'}</div>
            </div>
          ))}
        </div>
      </Card>

      {/* AI Model Training & Evaluation Metrics */}
      <Card className="space-y-4">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-violet-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            Trained AI Model Evaluation Metrics
          </h2>
        </div>
        <div className="grid gap-3 md:grid-cols-3">
          {Object.entries(metricsQuery.data?.models || {}).map(([name, m]) => (
            <div key={name} className="rounded-xl border border-slate-800 bg-[#080B14]/70 p-4 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-cyan-300">{name}</span>
                <StatusBadge status={m.status} />
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {m.dataset_name} {m.is_synthetic_benchmark ? '(Synthetic Benchmark)' : ''}
              </p>
              {m.test_metrics ? (
                <div className="mt-3 grid grid-cols-2 gap-2 font-mono text-xs">
                  <div>Acc: <strong className="text-slate-100">{(m.test_metrics.accuracy * 100).toFixed(2)}%</strong></div>
                  <div>F1: <strong className="text-emerald-300">{m.test_metrics.f1.toFixed(4)}</strong></div>
                  <div>Prec: <strong className="text-slate-100">{m.test_metrics.precision.toFixed(4)}</strong></div>
                  <div>Rec: <strong className="text-slate-100">{m.test_metrics.recall.toFixed(4)}</strong></div>
                  <div className="col-span-2">
                    ROC-AUC: <strong className="text-cyan-300">{m.test_metrics.roc_auc.toFixed(4)}</strong>
                  </div>
                </div>
              ) : (
                <p className="mt-3 text-xs text-slate-400">Not trained yet or report unavailable.</p>
              )}
              {m.known_limitations?.[0] && <p className="mt-2 text-xs text-slate-400">{m.known_limitations[0]}</p>}
              {m.ablation_without_is_https && typeof m.ablation_without_is_https.f1 === 'number' && (
                <p className="mt-2 border-t border-slate-800 pt-2 text-xs text-amber-300">
                  No-HTTPS ablation F1: {m.ablation_without_is_https.f1.toFixed(4)}
                </p>
              )}
            </div>
          ))}
        </div>
      </Card>

      {/* Audit Log */}
      {auditQuery.data && (
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-slate-100">Recent Audit Log</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">User</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {auditQuery.data.items.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2 pr-3 font-mono text-cyan-300">{log.action}</td>
                    <td className="py-2 pr-3 text-slate-300">{log.user_email || 'anonymous'}</td>
                    <td className="py-2 pr-3"><StatusBadge status={log.status} /></td>
                    <td className="py-2 text-slate-400">{formatDateTime(log.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
        </div>
      </details>
    </div>
  );
}
