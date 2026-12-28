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
  critical: '#B3202A',
  high: '#E0A92E',
  moderate: '#5B625D',
  low: '#0F6B3F',
};

const CAT_COLORS = ['#0F6B3F'];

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
    { label: 'Checks', value: kpis?.total_analyses ?? 0, icon: Radar, color: 'text-green' },
    { label: 'Dangerous or suspicious', value: kpis?.threats_detected ?? 0, icon: ShieldAlert, color: 'text-ink' },
    { label: 'Most dangerous', value: kpis?.critical_alerts ?? 0, icon: AlertOctagon, color: 'text-red' },
    { label: 'Fake messages', value: kpis?.phishing_detections ?? 0, icon: MailWarning, color: 'text-green' },
    { label: 'Bad links', value: kpis?.suspicious_urls ?? 0, icon: Link2, color: 'text-green' },
    { label: 'Unusual activity', value: kpis?.behavioral_anomalies ?? 0, icon: Activity, color: 'text-ink' },
    { label: 'Open cases', value: kpis?.open_incidents ?? 0, icon: ShieldAlert, color: 'text-red' },
    { label: 'Blocked now', value: overview.data?.defense.active_blocks ?? 0, icon: ShieldCheck, color: 'text-green' },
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
                  ? 'border-white bg-white text-ink'
                  : 'border-line bg-white text-muted'
              }`}
            >
              <FlaskConical className="h-3.5 w-3.5" />
              {includeSynthetic ? 'Showing examples' : 'Real data only'}
            </button>
            <Link to="/">
              <Button variant="secondary" size="sm">
                <Radar className="h-3.5 w-3.5" /> New check
              </Button>
            </Link>
          </div>
        }
      />

      {user?.role !== 'viewer' && (overview.data?.defense.waiting_for_review ?? 0) > 0 && (
        <Link to="/defense" className="flex items-center gap-2 rounded-lg border border-red bg-white px-4 py-2.5 text-xs text-red hover:bg-mist">
          <ShieldAlert className="h-4 w-4" /> {overview.data?.defense.waiting_for_review} waiting for your decision
        </Link>
      )}

      {overview.error && <ErrorBanner message={(overview.error as Error).message} />}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        {kpiCards.map(({ label, value, icon: Icon, color }) => (
          <Card key={label} className="lynx-card-hover p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium uppercase tracking-wider text-muted">
                {label}
              </span>
              <Icon className={`h-4 w-4 ${color}`} />
            </div>
            {overview.isLoading ? (
              <Skeleton className="mt-2 h-8 w-16" />
            ) : (
              <div className="mt-2 text-2xl font-bold tracking-tight text-ink">{value}</div>
            )}
          </Card>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-ink">Last 10 days</h2>
              <p className="text-xs text-muted">All checks, and the dangerous ones</p>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activity.data?.series || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#DDDFDA" />
                <XAxis dataKey="label" stroke="#5B625D" fontSize={11} />
                <YAxis stroke="#5B625D" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#DDDFDA',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
                <Area type="monotone" dataKey="total" name="Total Scans" stroke="#0F6B3F" fill="#0F6B3F" fillOpacity={0.12} strokeWidth={2} />
                <Area type="monotone" dataKey="threats" name="High/Critical" stroke="#B3202A" fill="#B3202A" fillOpacity={0.12} strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold text-ink">How serious</h2>
          <p className="mb-3 text-xs text-muted">All checks by level</p>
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
                      <Cell key={entry.key} fill={SEVERITY_COLORS[entry.key] || '#5B625D'} />
                    ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#DDDFDA',
                    borderRadius: '8px',
                    fontSize: '12px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-1 flex flex-wrap justify-center gap-3 text-xs">
            {(dist.data?.by_severity || []).map((s) => (
              <div key={s.key} className="flex items-center gap-1.5 text-muted">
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
          <h2 className="text-sm font-semibold text-ink">What was checked</h2>
          <p className="mb-3 text-xs text-muted">Checks by type</p>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dist.data?.by_category || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#DDDFDA" />
                <XAxis dataKey="name" stroke="#5B625D" fontSize={10} />
                <YAxis stroke="#5B625D" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    borderColor: '#DDDFDA',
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
              <h2 className="text-sm font-semibold text-ink">AI checkers</h2>
              <p className="text-xs text-muted">
                Loaded inference services ({overview.data?.model_health.loaded_count ?? 0}/
                {overview.data?.model_health.total_models ?? 4} active)
              </p>
            </div>
            <Link to="/settings" className="text-xs text-green hover:underline">
              Configure <ArrowRight className="inline h-3 w-3" />
            </Link>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {Object.entries(models).map(([key, m]) => (
              <div key={key} className="rounded-xl border border-line bg-white p-3.5">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-mono text-xs text-green">{key}</span>
                  <StatusBadge status={m.status} />
                </div>
                <div className="mt-2 text-xs font-semibold text-ink">{m.display_name}</div>
                <div className="mt-1 text-xs text-muted">{m.dataset}</div>
                <div className="mt-2 text-xs font-mono text-muted">
                  v{m.version} {m.device ? `· ${m.device}` : ''}
                </div>
                {m.load_error && <p className="mt-1 text-xs text-red">{m.load_error}</p>}
              </div>
            ))}
          </div>
        </Card>
      </div>

      {/* Recent Events Table + Recent cases */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-ink">Recent checks</h2>
            <Link to="/" className="text-xs text-green hover:underline">
              New check
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-line text-xs uppercase tracking-wider text-muted">
                <tr>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Target / Summary</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {(overview.data?.recent_events || []).map((ev) => (
                  <tr key={ev.id} className="hover:bg-mist">
                    <td className="py-2.5 pr-3 font-mono text-green">{ev.analysis_type}</td>
                    <td className="max-w-[260px] truncate py-2.5 pr-3 text-ink">
                      <span className="mr-1.5">{ev.input_summary}</span>
                      {ev.is_synthetic && <SyntheticBadge />}
                    </td>
                    <td className="py-2.5 pr-3 font-semibold text-ink">{Math.round(ev.risk_score)}</td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="whitespace-nowrap py-2.5 text-muted">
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
            <h2 className="text-sm font-semibold text-ink">Recent cases</h2>
            <Link to="/incidents" className="text-xs text-green hover:underline">
              All cases
            </Link>
          </div>
          <div className="space-y-2.5">
            {(overview.data?.recent_investigations || []).map((inc) => (
              <Link
                key={inc.id}
                to={`/incidents?id=${inc.id}`}
                className="block rounded-lg border border-line bg-white p-3 transition hover:border-green"
              >
                <div className="flex items-center justify-between gap-2">
                  <StatusBadge status={inc.status} />
                  <SeverityBadge severity={inc.severity} />
                </div>
                <div className="mt-1.5 text-xs font-semibold text-ink">{inc.title}</div>
                <div className="mt-0.5 text-xs text-muted">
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
