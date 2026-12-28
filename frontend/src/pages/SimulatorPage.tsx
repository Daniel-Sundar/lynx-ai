import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, Play } from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  RiskGauge,
  SectionHeader,
  SeverityBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { SimulationScenario, SimulationSession } from '@/types/api';

export function SimulatorPage() {
  const qc = useQueryClient();
  const [activeSession, setActiveSession] = useState<SimulationSession | null>(null);

  const scenariosQuery = useQuery({
    queryKey: ['sim-scenarios'],
    queryFn: () => apiRequest<{ items: SimulationScenario[] }>('/api/v1/simulator/scenarios'),
  });

  const sessionsQuery = useQuery({
    queryKey: ['sim-sessions'],
    queryFn: () => apiRequest<{ items: SimulationSession[] }>('/api/v1/simulator/sessions'),
  });

  const runMut = useMutation({
    mutationFn: (scenario_key: string) =>
      apiRequest<SimulationSession>('/api/v1/simulator/sessions', {
        method: 'POST',
        body: JSON.stringify({ scenario_key }),
      }),
    onSuccess: (data) => {
      setActiveSession(data);
      void qc.invalidateQueries({ queryKey: ['sim-sessions'] });
    },
  });

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Practice"
        subtitle="Try made-up attacks and learn what to do. Nothing here is real."
      />

      {runMut.error && <ErrorBanner message={(runMut.error as Error).message} />}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {(scenariosQuery.data?.items || []).map((sc) => (
          <Card key={sc.key} className="lynx-card-hover flex flex-col justify-between space-y-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <Badge className="border-green bg-white text-green">
                  {sc.category}
                </Badge>
                <span className="text-xs text-muted">{sc.difficulty}</span>
              </div>
              <h3 className="mt-2.5 text-sm font-bold text-ink">{sc.title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-muted">{sc.description}</p>
            </div>
            <div className="flex items-center justify-between border-t border-line pt-3">
              <span className="text-xs text-muted">{sc.workflow_steps} steps</span>
              <Button
                size="sm"
                loading={runMut.isPending && runMut.variables === sc.key}
                onClick={() => runMut.mutate(sc.key)}
              >
                <Play className="h-3.5 w-3.5" /> Start
              </Button>
            </div>
          </Card>
        ))}
      </div>

      {activeSession && (
        <Card className="space-y-5 border-green">
          <div className="flex flex-col gap-4 border-b border-line pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-4">
              <RiskGauge score={activeSession.score} />
              <div>
                <div className="flex items-center gap-2">
                  <SyntheticBadge />
                  <Badge className="border-green bg-white text-green">
                    {activeSession.status}
                  </Badge>
                </div>
                <h2 className="mt-1.5 text-lg font-bold text-ink">
                  {activeSession.scenario_title}
                </h2>
                <p className="mt-0.5 text-xs text-muted">{activeSession.final_assessment}</p>
              </div>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-green">
                What happened
              </h3>
              <div className="space-y-2">
                {(activeSession.events || []).map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-line bg-white p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-ink">
                        {ev.sequence_order}. {ev.event_title}
                      </span>
                      <SeverityBadge severity={ev.severity} />
                    </div>
                    <p className="mt-1 text-muted">{ev.description}</p>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-green">
                What to do
              </h3>
              <ul className="space-y-2">
                {(activeSession.recommended_workflow || []).map((step, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 rounded-lg border border-line bg-white p-2.5 text-xs text-ink"
                  >
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-green" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      )}

      {(sessionsQuery.data?.items || []).length > 0 && (
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-ink">Earlier practice</h2>
          <div className="flex flex-wrap gap-2">
            {(sessionsQuery.data?.items || []).map((s) => (
              <button
                key={s.id}
                onClick={async () => {
                  const full = await apiRequest<SimulationSession>(`/api/v1/simulator/sessions/${s.id}`);
                  setActiveSession(full);
                }}
                className="rounded-lg border border-line bg-white px-3 py-2 text-left text-xs hover:border-green"
              >
                <div className="font-semibold text-ink">{s.scenario_title}</div>
                <div className="text-xs text-muted">
                  Score: {s.score ?? 'N/A'}
                </div>
              </button>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
