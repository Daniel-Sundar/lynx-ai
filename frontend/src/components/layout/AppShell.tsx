import React, { useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  Activity,
  Bell,
  Bot,
  ChevronLeft,
  ChevronRight,
  FileText,
  FlaskConical,
  Globe,
  LayoutDashboard,
  Link2,
  LogOut,
  MailWarning,
  Menu,
  Network,
  Radar,
  Search,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { LynxLogo } from '@/components/ui/LynxLogo';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import type { DashboardOverview } from '@/types/api';
import { cn, severityStyles } from '@/lib/utils';

const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, exact: true },
  { to: '/scanner', label: 'Threat Scanner', icon: Radar },
  { to: '/email', label: 'Email Intelligence', icon: MailWarning },
  { to: '/url', label: 'URL Intelligence', icon: Link2 },
  { to: '/intelligence', label: 'Threat Intel', icon: Globe },
  { to: '/graph', label: 'Threat Graph', icon: Network },
  { to: '/behavior', label: 'Behavioral Monitor', icon: Activity },
  { to: '/incidents', label: 'Incidents', icon: ShieldAlert },
  { to: '/copilot', label: 'AI Copilot', icon: Bot },
  { to: '/simulator', label: 'Defense Simulator', icon: FlaskConical },
  { to: '/reports', label: 'Reports', icon: FileText },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export function AppShell() {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const overviewQuery = useQuery({
    queryKey: ['dashboard-overview', true],
    queryFn: () => apiRequest<DashboardOverview>('/api/v1/dashboard/overview?include_synthetic=true'),
    refetchInterval: 45000,
  });

  const currentNav = NAV_ITEMS.find((item) =>
    item.exact ? location.pathname === item.to : location.pathname.startsWith(item.to),
  );

  const criticalCount = overviewQuery.data?.kpis.critical_alerts ?? 0;
  const recentAlerts = (overviewQuery.data?.recent_events ?? []).slice(0, 5);
  const loadedModels = overviewQuery.data?.model_health.loaded_count ?? 0;
  const totalModels = overviewQuery.data?.model_health.total_models ?? 3;

  const handleGlobalSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = globalSearch.trim();
    if (!q) return;
    if (q.startsWith('http://') || q.startsWith('https://')) {
      navigate(`/url?q=${encodeURIComponent(q)}`);
    } else if (q.includes('@')) {
      navigate(`/intelligence?q=${encodeURIComponent(q)}`);
    } else {
      navigate(`/incidents?q=${encodeURIComponent(q)}`);
    }
    setGlobalSearch('');
  };

  const handleSignOut = async () => {
    await logout();
    navigate('/login');
  };

  const renderNavLinks = (onNavigate?: () => void) => (
    <nav className="mt-4 flex-1 space-y-1 overflow-y-auto px-2.5">
      {NAV_ITEMS.map(({ to, label, icon: Icon, exact }) => (
        <NavLink
          key={to}
          to={to}
          end={exact}
          onClick={onNavigate}
          className={({ isActive }) =>
            cn(
              'group flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-all',
              isActive
                ? 'bg-gradient-to-r from-cyan-500/20 to-violet-500/10 text-cyan-300 border border-cyan-500/30 shadow-lynx-glow'
                : 'text-slate-400 border border-transparent hover:bg-slate-800/60 hover:text-slate-100',
            )
          }
          title={collapsed ? label : undefined}
        >
          <Icon className="h-4 w-4 shrink-0" />
          {!collapsed && <span className="truncate">{label}</span>}
        </NavLink>
      ))}
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-[#080B14] bg-lynx-grid bg-[size:32px_32px] text-slate-100">
      {/* Desktop sidebar */}
      <aside
        className={cn(
          'sticky top-0 hidden h-screen shrink-0 flex-col border-r border-slate-800/80 bg-[#0D1220]/95 backdrop-blur-xl transition-all duration-200 lg:flex',
          collapsed ? 'w-[74px]' : 'w-64',
        )}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/70 px-4">
          <Link to="/" className="overflow-hidden">
            <LynxLogo size={32} showWordmark={!collapsed} />
          </Link>
        </div>

        {renderNavLinks()}

        <div className="border-t border-slate-800/70 p-3">
          {!collapsed && (
            <div className="mb-2.5 rounded-lg border border-slate-800 bg-[#080B14]/70 px-3 py-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-400">AI Models Ready</span>
                <span
                  className={cn(
                    'font-semibold',
                    loadedModels === totalModels
                      ? 'text-emerald-400'
                      : loadedModels > 0
                        ? 'text-amber-400'
                        : 'text-rose-400',
                  )}
                >
                  {loadedModels}/{totalModels}
                </span>
              </div>
              <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-violet-500 transition-all"
                  style={{ width: `${(loadedModels / Math.max(1, totalModels)) * 100}%` }}
                />
              </div>
            </div>
          )}
          <button
            onClick={() => setCollapsed((c) => !c)}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 py-1.5 text-xs text-slate-400 transition hover:border-cyan-500/40 hover:text-slate-100"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" /> : <><ChevronLeft className="h-4 w-4" /> Collapse</>}
          </button>
        </div>
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col border-r border-slate-800 bg-[#0D1220]">
            <div className="flex h-16 items-center justify-between border-b border-slate-800 px-4">
              <LynxLogo size={30} showWordmark />
              <button
                onClick={() => setMobileOpen(false)}
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNavLinks(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-4 border-b border-slate-800/80 bg-[#0D1220]/90 px-4 backdrop-blur-xl sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-slate-800 p-2 text-slate-300 hover:bg-slate-800 lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="hidden text-xs text-slate-500 sm:flex sm:items-center sm:gap-1.5">
              <span>LYNX AI</span>
              <span>/</span>
              <span className="font-medium text-slate-200">{currentNav?.label ?? 'Command Center'}</span>
            </div>
          </div>

          <form onSubmit={handleGlobalSearch} className="relative hidden max-w-sm flex-1 md:block">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
              placeholder="Search incidents, URLs, indicators..."
              className="w-full rounded-lg border border-slate-800 bg-[#080B14]/90 py-1.5 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500/60 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
            />
          </form>

          <div className="flex items-center gap-2">
            {/* Notifications */}
            <div className="relative">
              <button
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setProfileOpen(false);
                }}
                className="relative rounded-lg border border-slate-800 bg-slate-900/60 p-2 text-slate-300 transition hover:border-cyan-500/40 hover:text-white"
                aria-label="Notifications"
              >
                <Bell className="h-4 w-4" />
                {criticalCount > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-bold text-white">
                    {criticalCount > 9 ? '9+' : criticalCount}
                  </span>
                )}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 rounded-xl border border-slate-700/80 bg-[#0D1220] p-3 shadow-2xl">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-200">Recent Events</span>
                    <Link
                      to="/incidents"
                      onClick={() => setNotifOpen(false)}
                      className="text-[11px] text-cyan-400 hover:underline"
                    >
                      View incidents
                    </Link>
                  </div>
                  <div className="space-y-1.5">
                    {recentAlerts.length === 0 ? (
                      <p className="py-4 text-center text-xs text-slate-500">No recent alerts.</p>
                    ) : (
                      recentAlerts.map((ev) => (
                        <div
                          key={ev.id}
                          className="rounded-lg border border-slate-800 bg-[#080B14]/70 px-2.5 py-2 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="truncate font-medium text-slate-200">{ev.analysis_type.toUpperCase()}</span>
                            <span className={cn('rounded-full border px-2 py-0.5 text-[10px] uppercase', severityStyles(ev.severity))}>
                              {ev.severity}
                            </span>
                          </div>
                          <p className="mt-0.5 truncate text-[11px] text-slate-400">{ev.input_summary}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Profile */}
            <div className="relative">
              <button
                onClick={() => {
                  setProfileOpen((v) => !v);
                  setNotifOpen(false);
                }}
                className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-2.5 py-1.5 text-left transition hover:border-cyan-500/40"
              >
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-gradient-to-br from-cyan-400 to-violet-500 text-[11px] font-bold text-slate-950">
                  {(user?.full_name || 'U').charAt(0).toUpperCase()}
                </div>
                <div className="hidden leading-tight sm:block">
                  <div className="max-w-[130px] truncate text-xs font-medium text-slate-100">
                    {user?.full_name}
                  </div>
                  <div className="text-[10px] uppercase tracking-wider text-cyan-400">
                    {user?.role}
                  </div>
                </div>
              </button>
              {profileOpen && (
                <div className="absolute right-0 mt-2 w-56 rounded-xl border border-slate-700/80 bg-[#0D1220] p-2 shadow-2xl">
                  <div className="border-b border-slate-800 px-3 py-2">
                    <div className="truncate text-xs font-semibold text-slate-100">{user?.full_name}</div>
                    <div className="truncate text-[11px] text-slate-400">{user?.email}</div>
                  </div>
                  <Link
                    to="/settings"
                    onClick={() => setProfileOpen(false)}
                    className="mt-1 flex items-center gap-2 rounded-lg px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 hover:text-white"
                  >
                    <Settings className="h-3.5 w-3.5" /> Settings
                  </Link>
                  <button
                    onClick={handleSignOut}
                    className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-xs text-rose-400 hover:bg-rose-500/10"
                  >
                    <LogOut className="h-3.5 w-3.5" /> Sign Out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6">
          <div className="mx-auto max-w-7xl">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
