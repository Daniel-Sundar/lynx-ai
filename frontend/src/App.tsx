import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from '@/hooks/useAuth';
import { AppShell } from '@/components/layout/AppShell';
import { LynxLogo } from '@/components/ui/LynxLogo';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { ThreatScannerPage } from '@/pages/ThreatScannerPage';
import { EmailIntelligencePage } from '@/pages/EmailIntelligencePage';
import { UrlIntelligencePage } from '@/pages/UrlIntelligencePage';
import { ThreatIntelPage } from '@/pages/ThreatIntelPage';
import { ThreatGraphPage } from '@/pages/ThreatGraphPage';
import { BehaviorMonitorPage } from '@/pages/BehaviorMonitorPage';
import { IncidentsPage } from '@/pages/IncidentsPage';
import { CopilotPage } from '@/pages/CopilotPage';
import { SimulatorPage } from '@/pages/SimulatorPage';
import { ReportsPage } from '@/pages/ReportsPage';
import { SettingsPage } from '@/pages/SettingsPage';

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
        <p className="mt-4 text-xs font-medium tracking-widest uppercase text-cyan-400">
          Initializing LYNX AI...
        </p>
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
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
              <Route index element={<DashboardPage />} />
              <Route path="scanner" element={<ThreatScannerPage />} />
              <Route path="email" element={<EmailIntelligencePage />} />
              <Route path="url" element={<UrlIntelligencePage />} />
              <Route path="intelligence" element={<ThreatIntelPage />} />
              <Route path="graph" element={<ThreatGraphPage />} />
              <Route path="behavior" element={<BehaviorMonitorPage />} />
              <Route path="incidents" element={<IncidentsPage />} />
              <Route path="copilot" element={<CopilotPage />} />
              <Route path="simulator" element={<SimulatorPage />} />
              <Route path="reports" element={<ReportsPage />} />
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
