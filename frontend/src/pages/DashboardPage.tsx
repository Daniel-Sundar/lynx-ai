import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  FlaskConical,
  Link2,
  MailWarning,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Button,
  Card,
  ErrorBanner,
  SectionHeader,
  SeverityBadge,
  Skeleton,
  StatusBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import type { DashboardOverview } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#EF4444',
  high: '#F97316',
  moderate: '#F59E0B',
  low: '#22C55E',
};

const CAT_COLORS = ['#22D3EE', '#8B5CF6', '#F59E0B', '#22C55E', '#EF4444'];

export function DashboardPage() {
  const { user } = useAuth();
  const [includeSynthetic, setIncludeSynthetic] = useState(true);

  const overview = useQuery({
    queryKey: ['dashboard-overview', includeSynthetic],
    queryFn: () =>
      apiRequest<DashboardOverview>(`/api/v1/dashboard/overview?include_synthetic=${includeSynthetic}`),
  });

  const activity = useQuery({
    queryKey: ['dashboard-activity', includeSynthetic],
    queryFn: () =>
      apiRequest<{ series: Array<{ label: string; total: number; threats: number; critical: number }> }>(
        `/api/v1/dashboard/activity?days=10&include_synthetic=${includeSynthetic}`,
      ),
  });

  const dist = useQuery({
    queryKey: ['dashboard-dist', includeSynthetic],
    queryFn: () =>
      apiRequest<{
        by_category: Array<{ name: string; count: number }>;
        by_severity: Array<{ name: string; key: string; count: number }>;
      }>(`/api/v1/dashboard/threat-distribution?include_synthetic=${includeSynthetic}`),
  });

  const kpis = overview.data?.kpis;
  const models = overview.data?.model_health?.models || {};

  const kpiCards = [
    { label: 'Checks', value: kpis?.total_analyses ?? 0, icon: Radar, color: 'text-cyan-400' },
    { label: 'Dangerous or suspicious', value: kpis?.threats_detected ?? 0, icon: ShieldAlert, color: 'text-orange-400' },
    { label: 'Most dangerous', value: kpis?.critical_alerts ?? 0, icon: AlertOctagon, color: 'text-red-400' },
    { label: 'Fake messages', value: kpis?.phishing_detections ?? 0, icon: MailWarning, color: 'text-violet-400' },
    { label: 'Bad links', value: kpis?.suspicious_urls ?? 0, icon: Link2, color: 'text-cyan-300' },
    { label: 'Unusual activity', value: kpis?.behavioral_anomalies ?? 0, icon: Activity, color: 'text-amber-400' },
    { label: 'Open cases', value: kpis?.open_incidents ?? 0, icon: ShieldAlert, color: 'text-rose-400' },
    { label: 'Blocked now', value: overview.data?.defense.active_blocks ?? 0, icon: ShieldCheck, color: 'text-emerald-400' },
  ];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Statistics"
        subtitle="Checks, threats and cases in numbers."
        action={
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setIncludeSynthetic((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                includeSynthetic
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                  : 'border-slate-700 bg-slate-900 text-slate-400'
              }`}
            >
              <FlaskConical className="h-3.5 w-3.5" />
              {includeSynthetic ? 'Showing examples' : 'Real data only'}
            </button>
            <Link to="/">
              <Button size="sm">
                <Radar className="h-3.5 w-3.5" /> New check
              </Button>
            </Link>
          </div>
        }
      />

      {user?.role !== 'viewer' && (overview.data?.defense.waiting_for_review ?? 0) > 0 && (
        <Link to="/defense" className="flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-200 hover:bg-red-500/15">
          <ShieldAlert className="h-4 w-4" /> {overview.data?.defense.waiting_for_review} waiting for your decision
        </Link>
      )}

      {overview.error && <ErrorBanner message={(overview.error as Error).message} />}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {kpiCards.map(({ label, value, icon: Icon, color }) => (
          <Card key={label} className="lynx-card-hover p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {label}
              </span>
              <Icon className={`h-4 w-4 ${color}`} />
            </div>
            {overview.isLoading ? (
              <Skeleton className="mt-2 h-8 w-16" />
            ) : (
              <div className="mt-2 text-2xl font-bold tracking-tight text-slate-50">{value}</div>
            )}
          </Card>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Last 10 days</h2>
              <p className="text-xs text-slate-400">All checks, and the dangerous ones</p>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activity.data?.series || []}>
                <defs>
                  <linearGradient id="totGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22D3EE" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#22D3EE" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="thrGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
                <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Area type="monotone" dataKey="total" name="Total Scans" stroke="#22D3EE" fill="url(#totGrad)" strokeWidth={2} />
                <Area type="monotone" dataKey="threats" name="High/Critical" stroke="#EF4444" fill="url(#thrGrad)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-slate-100">How serious</h2>
          <p className="mb-3 text-xs text-slate-400">All checks by level</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={(dist.data?.by_severity || []).filter((s) => s.count > 0)}
                  dataKey="count"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={76}
                  paddingAngle={3}
                >
                  {(dist.data?.by_severity || [])
                    .filter((s) => s.count > 0)
                    .map((entry) => (
                      <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || '#64748B'} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-1 flex flex-wrap justify-center gap-3 text-xs">
            {(dist.data?.by_severity || []).map((s) => (
              <div key={s.key} className="flex items-center gap-1.5 text-slate-300">
                <span
                  className="h-2 w-2 rounded-full"
                  style={{ backgroundColor: SEVERITY_COLORS[s.key] }}
                />
                <span>
                  {s.name}: <strong>{s.count}</strong>
                </span>
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Category chart + AI Model Health */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <h2 className="text-sm font-semibold text-slate-100">What was checked</h2>
          <p className="mb-3 text-xs text-slate-400">Checks by type</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dist.data?.by_category || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#64748B" fontSize={10} />
                <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0D1220',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {(dist.data?.by_category || []).map((_, idx) => (
                    <Cell key={idx} fill={CAT_COLORS[idx % CAT_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card className="lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">AI checkers</h2>
              <p className="text-xs text-slate-400">
                Loaded inference services ({overview.data?.model_health.loaded_count ?? 0}/
                {overview.data?.model_health.total_models ?? 4} active)
              </p>
            </div>
            <Link to="/settings" className="text-xs text-cyan-400 hover:underline">
              Configure <ArrowRight className="inline h-3 w-3" />
            </Link>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {Object.entries(models).map(([key, m]) => (
              <div key={key} className="rounded-xl border border-slate-800 bg-[#080B14]/70 p-3.5">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-mono text-xs text-cyan-300">{key}</span>
                  <StatusBadge status={m.status} />
                </div>
                <div className="mt-2 text-xs font-semibold text-slate-100">{m.display_name}</div>
                <div className="mt-1 text-xs text-slate-400">{m.dataset}</div>
                <div className="mt-2 text-xs font-mono text-slate-400">
                  v{m.version} {m.device ? `· ${m.device}` : ''}
                </div>
                {m.load_error && <p className="mt-1 text-xs text-rose-400">{m.load_error}</p>}
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Recent Events Table + Recent cases */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent checks</h2>
            <Link to="/" className="text-xs text-cyan-400 hover:underline">
              New check
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-xs uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Target / Summary</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(overview.data?.recent_events || []).map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ev.analysis_type}</td>
                    <td className="max-w-[260px] truncate py-2.5 pr-3 text-slate-200">
                      <span className="mr-1.5">{ev.input_summary}</span>
                      {ev.is_synthetic && <SyntheticBadge />}
                    </td>
                    <td className="py-2.5 pr-3 font-semibold text-slate-100">{Math.round(ev.risk_score)}</td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="whitespace-nowrap py-2.5 text-slate-400">
                      {formatDateTime(ev.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent cases</h2>
            <Link to="/incidents" className="text-xs text-cyan-400 hover:underline">
              All cases
            </Link>
          </div>
          <div className="space-y-2.5">
            {(overview.data?.recent_investigations || []).map((inc) => (
              <Link
                key={inc.id}
                to={`/incidents?id=${inc.id}`}
                className="block rounded-lg border border-slate-800 bg-[#080B14]/70 p-3 transition hover:border-cyan-500/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge status={inc.status} />
                  <SeverityBadge severity={inc.severity} />
                </div>
                <div className="mt-1.5 text-xs font-semibold text-slate-100">{inc.title}</div>
                <div className="mt-0.5 text-xs text-slate-400">
                  {inc.category} · {formatDateTime(inc.updated_at)}
                </div>
              </Link>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
