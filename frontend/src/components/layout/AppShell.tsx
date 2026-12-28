import { Suspense, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Bell, ChevronDown, LogOut, Menu, Settings, X } from 'lucide-react';
import { VerdictBadge } from '@/components/check/Verdict';
import { MAIN_NAV, MORE_NAV, SETTINGS_NAV, type NavItem } from '@/components/layout/nav';
import { SearchBox } from '@/components/layout/SearchBox';
import { LynxLogo } from '@/components/ui/LynxLogo';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import { levelOf, titleOf } from '@/lib/plain';
import type { AnalysisRecord } from '@/types/api';
import { cn } from '@/lib/utils';

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const qc = useQueryClient();
  const staff = user?.role !== 'viewer';
  const inMore = MORE_NAV.some((i) => location.pathname.startsWith(i.to));
  const [moreOpen, setMoreOpen] = useState(inMore);

  const alertsQuery = useQuery({
    queryKey: ['checks', 'alerts'],
    queryFn: () => apiRequest<{ items: AnalysisRecord[] }>('/api/v1/ai/analyses?limit=5&level=danger&include_synthetic=false'),
    refetchInterval: 45000,
  });
  const alerts = alertsQuery.data?.items ?? [];

  const handleSignOut = async () => {
    await logout();
    qc.clear(); // the next person on this device must not see these results
    navigate('/login');
  };

  const link = ({ to, label, icon: Icon }: NavItem, onNavigate?: () => void) => (
    <NavLink
      key={to} to={to} end={to === '/'} onClick={onNavigate}
      className={({ isActive }) => cn(
        'flex min-h-[44px] items-center gap-3 rounded-lg px-3 text-sm font-medium transition-colors',
        isActive ? 'bg-gold text-ink' : 'text-white hover:bg-white hover:text-green',
      )}
    >
      <Icon className="h-5 w-5 shrink-0" aria-hidden /> {label}
    </NavLink>
  );

  const renderNav = (onNavigate?: () => void) => (
    <nav className="flex flex-1 flex-col gap-1 overflow-y-auto p-3" aria-label="Main">
      {MAIN_NAV.filter((i) => !i.staff || staff).map((i) => link(i, onNavigate))}
      {staff && (
        <>
          <button
            type="button" aria-expanded={moreOpen} onClick={() => setMoreOpen((v) => !v)}
            className="mt-3 flex min-h-[44px] items-center justify-between rounded-lg px-3 text-sm font-medium text-white hover:bg-white hover:text-green"
          >
            More tools <ChevronDown className={cn('h-4 w-4 transition', moreOpen && 'rotate-180')} aria-hidden />
          </button>
          {moreOpen && MORE_NAV.map((i) => link(i, onNavigate))}
        </>
      )}
      <div className="mt-auto pt-3">{link(SETTINGS_NAV, onNavigate)}</div>
    </nav>
  );

  return (
    <div className="flex min-h-screen bg-white text-ink">
      <a href="#main" className="sr-only z-50 rounded-lg bg-gold px-4 py-2 font-semibold text-ink focus:not-sr-only focus:absolute focus:left-4 focus:top-3">Skip to content</a>
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col bg-green lg:flex">
        <Link to="/" className="flex h-[80px] items-center bg-gold px-4" aria-label="LYNX AI home"><LynxLogo size={32} showWordmark /></Link>
        {renderNav()}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-ink/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 flex w-64 flex-col bg-green">
            <div className="flex h-16 items-center justify-between bg-gold px-4">
              <LynxLogo size={30} showWordmark />
              <button
                onClick={() => setMobileOpen(false)}
                aria-label="Close menu"
                className="flex h-11 w-11 items-center justify-center rounded-lg text-ink hover:bg-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            {renderNav(() => setMobileOpen(false))}
          </aside>
        </div>
      )}

      {/* Main area */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-[80px] items-center justify-between gap-3 border-b-8 border-gold bg-red px-3 sm:px-6">
          <SearchBox />

          <div className="flex items-center gap-2">
            {/* Notifications */}
            <div className="relative">
              <button
                onClick={() => {
                  setNotifOpen((v) => !v);
                  setProfileOpen(false);
                }}
                className="relative flex h-11 w-11 items-center justify-center rounded-lg border border-line bg-white text-muted transition hover:border-green hover:text-ink"
                aria-label={`Alerts (${alerts.length})`}
                aria-expanded={notifOpen}
              >
                <Bell className="h-5 w-5" />
                {alerts.length > 0 && <span className="absolute right-2 top-2 h-2.5 w-2.5 rounded-full bg-red" />}
              </button>
              {notifOpen && (
                <div className="absolute right-0 mt-2 w-[min(20rem,calc(100vw-1.5rem))] rounded-xl border border-line bg-white p-2">
                  <p className="px-2 py-1.5 text-sm font-semibold text-ink">Recent warnings</p>
                  {alerts.length === 0 ? <p className="px-2 pb-3 text-sm text-muted">Nothing dangerous found recently.</p> : alerts.map((a) => (
                    <Link key={a.id} to={`/check/${a.id}`} onClick={() => setNotifOpen(false)} className="flex min-h-[48px] items-center justify-between gap-3 rounded-lg px-2 py-2 text-sm text-ink hover:bg-mist">
                      <span className="min-w-0 truncate">{titleOf(a)}</span><VerdictBadge level={levelOf(a)} />
                    </Link>
                  ))}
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
                aria-label="Your account"
                aria-expanded={profileOpen}
                className="flex h-11 items-center gap-2 rounded-lg border border-line bg-white px-2.5 text-left transition hover:border-green"
              >
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-gold text-xs font-bold text-ink">
                  {(user?.full_name || 'U').charAt(0).toUpperCase()}
                </div>
                <div className="hidden leading-tight sm:block">
                  <div className="max-w-[130px] truncate text-xs font-medium text-ink">
                    {user?.full_name}
                  </div>
                </div>
              </button>
              {profileOpen && (
                <div className="absolute right-0 mt-2 w-56 rounded-xl border border-line bg-white p-2">
                  <div className="border-b border-line px-3 py-2">
                    <div className="truncate text-xs font-semibold text-ink">{user?.full_name}</div>
                    <div className="truncate text-xs text-muted">{user?.email}</div>
                  </div>
                  <Link
                    to="/settings"
                    onClick={() => setProfileOpen(false)}
                    className="mt-1 flex items-center gap-2 rounded-lg min-h-[44px] px-3 text-sm text-muted hover:bg-mist hover:text-ink"
                  >
                    <Settings className="h-3.5 w-3.5" /> Settings
                  </Link>
                  <button
                    onClick={handleSignOut}
                    className="flex w-full items-center gap-2 rounded-lg min-h-[44px] px-3 text-sm text-red hover:bg-mist"
                  >
                    <LogOut className="h-3.5 w-3.5" /> Sign out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main id="main" className="flex-1 p-4 pb-24 sm:p-6 lg:pb-6">
          <div className="mx-auto max-w-7xl">
            <Suspense fallback={<p className="py-10 text-center text-sm text-muted">Loading…</p>}>
              <Outlet />
            </Suspense>
          </div>
        </main>
        <footer className="sticky bottom-0 z-20 hidden bg-gold px-6 py-3.5 text-center text-sm font-semibold text-ink lg:block">Detect. Understand. Predict. Defend.</footer>
      </div>

      {/* Phone and tablet bar */}
      <nav className="fixed inset-x-0 bottom-0 z-30 flex bg-green pb-[env(safe-area-inset-bottom)] lg:hidden" aria-label="Quick links">
        {MAIN_NAV.filter((i) => ['/', '/history', '/copilot'].includes(i.to)).map(({ to, label, icon: Icon }) => (
          <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => cn('flex min-h-[60px] flex-1 flex-col items-center justify-center gap-1 text-xs font-medium', isActive ? 'bg-gold text-ink' : 'text-white')}>
            <Icon className="h-5 w-5" aria-hidden /> {label}
          </NavLink>
        ))}
        <button type="button" onClick={() => setMobileOpen(true)} className="flex min-h-[60px] flex-1 flex-col items-center justify-center gap-1 text-xs font-medium text-white">
          <Menu className="h-5 w-5" aria-hidden /> Menu
        </button>
      </nav>
    </div>
  );
}
