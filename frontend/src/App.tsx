import React, { lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from '@/hooks/useAuth';
import { AppShell } from '@/components/layout/AppShell';
import { LynxLogo } from '@/components/ui/LynxLogo';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';

// Pages load on demand so the first visit stays fast.
const HomePage = lazy(() => import('@/pages/HomePage').then((m) => ({ default: m.HomePage })));
const CheckPage = lazy(() => import('@/pages/CheckPage').then((m) => ({ default: m.CheckPage })));
const HistoryPage = lazy(() => import('@/pages/HistoryPage').then((m) => ({ default: m.HistoryPage })));
const DashboardPage = lazy(() => import('@/pages/DashboardPage').then((m) => ({ default: m.DashboardPage })));
const ThreatScannerPage = lazy(() => import('@/pages/ThreatScannerPage').then((m) => ({ default: m.ThreatScannerPage })));
const ThreatIntelPage = lazy(() => import('@/pages/ThreatIntelPage').then((m) => ({ default: m.ThreatIntelPage })));
const ThreatGraphPage = lazy(() => import('@/pages/ThreatGraphPage').then((m) => ({ default: m.ThreatGraphPage })));
const BehaviorMonitorPage = lazy(() => import('@/pages/BehaviorMonitorPage').then((m) => ({ default: m.BehaviorMonitorPage })));
const IncidentsPage = lazy(() => import('@/pages/IncidentsPage').then((m) => ({ default: m.IncidentsPage })));
const CopilotPage = lazy(() => import('@/pages/CopilotPage').then((m) => ({ default: m.CopilotPage })));
const SimulatorPage = lazy(() => import('@/pages/SimulatorPage').then((m) => ({ default: m.SimulatorPage })));
const ReportsPage = lazy(() => import('@/pages/ReportsPage').then((m) => ({ default: m.ReportsPage })));
const SettingsPage = lazy(() => import('@/pages/SettingsPage').then((m) => ({ default: m.SettingsPage })));
const DefensePage = lazy(() => import('@/pages/DefensePage').then((m) => ({ default: m.DefensePage })));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-[#080B14] text-slate-300">
        <LynxLogo size={48} showWordmark={false} />
        <p className="mt-4 text-xs font-medium text-slate-300">
          Loading
        </p>
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function StaffRoute({ children }: { children: React.ReactNode }) {
  const { user } = useAuth();
  return user?.role === 'viewer' ? <Navigate to="/" replace /> : <>{children}</>;
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <AppShell />
                </ProtectedRoute>
              }
            >
              <Route index element={<HomePage />} />
              <Route path="check/:id" element={<CheckPage />} />
              <Route path="history" element={<HistoryPage />} />
              <Route path="stats" element={<StaffRoute><DashboardPage /></StaffRoute>} />
              <Route path="scanner" element={<StaffRoute><ThreatScannerPage /></StaffRoute>} />
              <Route path="intelligence" element={<StaffRoute><ThreatIntelPage /></StaffRoute>} />
              <Route path="graph" element={<StaffRoute><ThreatGraphPage /></StaffRoute>} />
              <Route path="behavior" element={<StaffRoute><BehaviorMonitorPage /></StaffRoute>} />
              <Route path="defense" element={<StaffRoute><DefensePage /></StaffRoute>} />
              <Route path="incidents" element={<IncidentsPage />} />
              <Route path="copilot" element={<CopilotPage />} />
              <Route path="simulator" element={<SimulatorPage />} />
              <Route path="reports" element={<StaffRoute><ReportsPage /></StaffRoute>} />
              <Route path="settings" element={<SettingsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </QueryClientProvider>
  );
}

export default App;
