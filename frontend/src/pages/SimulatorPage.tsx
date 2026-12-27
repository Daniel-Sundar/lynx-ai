import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CheckCircle2, FlaskConical, Play } from 'lucide-react';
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
        title="Cyber Defense Simulator"
        subtitle="Safe, educational tabletop simulations using strictly fictional RFC 2606 / RFC 5737 synthetic artifacts evaluated by loaded AI models."
        action={<SyntheticBadge />}
      />

      <div className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-4 py-2.5 text-xs text-amber-200">
        <FlaskConical className="mr-1.5 inline h-3.5 w-3.5 text-amber-400" />
        Defensive education only: zero offensive payloads, zero external scanning, zero system modifications.
      </div>

      {runMut.error && <ErrorBanner message={(runMut.error as Error).message} />}

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {(scenariosQuery.data?.items || []).map((sc) => (
          <Card key={sc.key} className="lynx-card-hover flex flex-col justify-between space-y-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <Badge className="border-violet-500/30 bg-violet-500/10 text-violet-300">
                  {sc.category}
                </Badge>
                <span className="text-[11px] text-slate-400">{sc.difficulty}</span>
              </div>
              <h3 className="mt-2.5 text-sm font-bold text-slate-100">{sc.title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">{sc.description}</p>
            </div>
            <div className="flex items-center justify-between border-t border-slate-800 pt-3">
              <span className="text-[11px] text-slate-500">{sc.workflow_steps} defensive steps</span>
              <Button
                size="sm"
                loading={runMut.isPending && runMut.variables === sc.key}
                onClick={() => runMut.mutate(sc.key)}
              >
                <Play className="h-3.5 w-3.5" /> Run Scenario
              </Button>
            </div>
          </Card>
        ))}
      </div>

      {activeSession && (
        <Card className="space-y-5 border-cyan-500/30">
          <div className="flex flex-col gap-4 border-b border-slate-800 pb-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-4">
              <RiskGauge score={activeSession.score} />
              <div>
                <div className="flex items-center gap-2">
                  <SyntheticBadge />
                  <Badge className="border-emerald-500/30 bg-emerald-500/10 text-emerald-300">
                    {activeSession.status}
                  </Badge>
                </div>
                <h2 className="mt-1.5 text-lg font-bold text-slate-50">
                  {activeSession.scenario_title}
                </h2>
                <p className="mt-0.5 text-xs text-slate-300">{activeSession.final_assessment}</p>
              </div>
            </div>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
                Simulated Event Timeline
              </h3>
              <div className="space-y-2">
                {(activeSession.events || []).map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">
                        {ev.sequence_order}. {ev.event_title}
                      </span>
                      <SeverityBadge severity={ev.severity} />
                    </div>
                    <p className="mt-1 text-slate-400">{ev.description}</p>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-violet-300">
                Recommended Defensive Workflow
              </h3>
              <ul className="space-y-2">
                {(activeSession.recommended_workflow || []).map((step, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-2 rounded-lg border border-slate-800 bg-[#080B14]/60 p-2.5 text-xs text-slate-200"
                  >
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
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
          <h2 className="mb-3 text-sm font-semibold text-slate-100">Previous Simulation Runs</h2>
          <div className="flex flex-wrap gap-2">
            {(sessionsQuery.data?.items || []).map((s) => (
              <button
                key={s.id}
                onClick={async () => {
                  const full = await apiRequest<SimulationSession>(`/api/v1/simulator/sessions/${s.id}`);
                  setActiveSession(full);
                }}
                className="rounded-lg border border-slate-800 bg-[#080B14]/70 px-3 py-2 text-left text-xs hover:border-cyan-500/40"
              >
                <div className="font-semibold text-slate-200">{s.scenario_title}</div>
                <div className="text-[10px] text-slate-400">
                  Risk Score: {s.score ?? 'N/A'} · Synthetic
                </div>
              </button>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
