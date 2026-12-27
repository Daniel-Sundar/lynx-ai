import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  Cpu,
  FlaskConical,
  Link2,
  MailWarning,
  Radar,
  ShieldAlert,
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
    { label: 'Total Analyses', value: kpis?.total_analyses ?? 0, icon: Radar, color: 'text-cyan-400' },
    { label: 'Threats Detected', value: kpis?.threats_detected ?? 0, icon: ShieldAlert, color: 'text-orange-400' },
    { label: 'Critical Alerts', value: kpis?.critical_alerts ?? 0, icon: AlertOctagon, color: 'text-red-400' },
    { label: 'Phishing Emails', value: kpis?.phishing_detections ?? 0, icon: MailWarning, color: 'text-violet-400' },
    { label: 'Suspicious URLs', value: kpis?.suspicious_urls ?? 0, icon: Link2, color: 'text-cyan-300' },
    { label: 'Behavior Anomalies', value: kpis?.behavioral_anomalies ?? 0, icon: Activity, color: 'text-amber-400' },
    { label: 'Open Incidents', value: kpis?.open_incidents ?? 0, icon: ShieldAlert, color: 'text-rose-400' },
    { label: 'Avg Risk Score', value: kpis?.average_risk_score ?? 0, icon: Cpu, color: 'text-emerald-400' },
  ];

  return (
    <div className="space-y-6">
      <SectionHeader
        title="SOC Command Center"
        subtitle="Real-time threat posture, AI model readiness, and recent security investigations."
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
              {includeSynthetic ? 'Showing Synthetic Demo' : 'Real Data Only'}
            </button>
            <Link to="/scanner">
              <Button size="sm">
                <Radar className="h-3.5 w-3.5" /> New Threat Scan
              </Button>
            </Link>
          </div>
        }
      />

      {overview.error && <ErrorBanner message={(overview.error as Error).message} />}

      {overview.data?.contains_synthetic_data && includeSynthetic && (
        <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-200">
          <FlaskConical className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            Dashboard currently includes <strong>{kpis?.synthetic_analyses}</strong> clearly labeled{' '}
            <em>synthetic demonstration</em> record(s) seeded for walkthrough purposes. Toggle{' '}
            <strong>Real Data Only</strong> above to inspect exclusively live user-submitted scans.
          </span>
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {kpiCards.map(({ label, value, icon: Icon, color }) => (
          <Card key={label} className="lynx-card-hover p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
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
              <h2 className="text-sm font-semibold text-slate-100">Detection Activity (10 Days)</h2>
              <p className="text-xs text-slate-400">Total analyses vs. high/critical threats</p>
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
          <h2 className="text-sm font-semibold text-slate-100">Severity Distribution</h2>
          <p className="mb-3 text-xs text-slate-400">Stored assessments by severity band</p>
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
          <div className="mt-1 flex flex-wrap justify-center gap-3 text-[11px]">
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
          <h2 className="text-sm font-semibold text-slate-100">Threat Categories</h2>
          <p className="mb-3 text-xs text-slate-400">Distribution by analysis pipeline</p>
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
              <h2 className="text-sm font-semibold text-slate-100">AI Model Health & Readiness</h2>
              <p className="text-xs text-slate-400">
                Loaded inference services ({overview.data?.model_health.loaded_count ?? 0}/
                {overview.data?.model_health.total_models ?? 3} active)
              </p>
            </div>
            <Link to="/settings" className="text-xs text-cyan-400 hover:underline">
              Configure <ArrowRight className="inline h-3 w-3" />
            </Link>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            {Object.entries(models).map(([key, m]) => (
              <div key={key} className="rounded-xl border border-slate-800 bg-[#080B14]/70 p-3.5">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-mono text-[11px] text-cyan-300">{key}</span>
                  <StatusBadge status={m.status} />
                </div>
                <div className="mt-2 text-xs font-semibold text-slate-100">{m.display_name}</div>
                <div className="mt-1 text-[11px] text-slate-400">{m.dataset}</div>
                <div className="mt-2 text-[10px] font-mono text-slate-500">
                  v{m.version} {m.device ? `· ${m.device}` : ''}
                </div>
                {m.load_error && <p className="mt-1 text-[10px] text-rose-400">{m.load_error}</p>}
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Recent Events Table + Recent Investigations */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
            <Link to="/scanner" className="text-xs text-cyan-400 hover:underline">
              Open scanner
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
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
            <h2 className="text-sm font-semibold text-slate-100">Recent Investigations</h2>
            <Link to="/incidents" className="text-xs text-cyan-400 hover:underline">
              All incidents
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
                <div className="mt-0.5 text-[11px] text-slate-400">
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
