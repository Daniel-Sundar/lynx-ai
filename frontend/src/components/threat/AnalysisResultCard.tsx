import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertCircle,
  Bot,
  CheckCircle2,
  Cpu,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  RiskGauge,
  SeverityBadge,
  StatusBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

interface Contribution {
  feature: string;
  value: number;
  contribution: number;
  direction: string;
}

export function AnalysisResultCard({ result }: { result: AnalysisRecord }) {
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const [createdId, setCreatedId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const rawContribs = (
    (result.raw_result?.feature_contributions as Contribution[] | undefined) ||
    ((result.raw_result?.url as Record<string, unknown> | undefined)?.feature_contributions as
      | Contribution[]
      | undefined) ||
    []
  );

  const handleEscalateIncident = async () => {
    setCreating(true);
    setErr(null);
    try {
      const inc = await apiRequest<{ id: string }>('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `[${result.analysis_type.toUpperCase()}] ${result.classification} — ${result.input_summary.slice(0, 100)}`,
          description: result.explanation,
          severity: ['low', 'moderate', 'high', 'critical'].includes(result.severity)
            ? result.severity
            : 'moderate',
          category:
            result.analysis_type === 'email'
              ? 'Phishing'
              : result.analysis_type === 'url'
                ? 'Suspicious URL'
                : result.analysis_type === 'behavior'
                  ? 'Behavioral Anomaly'
                  : 'Correlated Threat',
          source: `LYNX AI (${result.model_name})`,
          related_analysis_id: result.id,
          related_indicators: result.indicators.slice(0, 15),
          is_synthetic: result.is_synthetic,
        }),
      });
      setCreatedId(inc.id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to create incident.');
    } finally {
      setCreating(false);
    }
  };

  return (
    <Card className="space-y-5 border-cyan-500/25">
      {/* Top summary */}
      <div className="flex flex-col gap-4 border-b border-slate-800 pb-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-4">
          <RiskGauge score={result.model_status === 'unavailable' ? null : result.risk_score} />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={result.severity} />
              <StatusBadge status={result.model_status} />
              {result.is_synthetic && <SyntheticBadge />}
            </div>
            <h3 className="mt-2 text-lg font-bold capitalize text-slate-50">
              {result.classification.replace(/_/g, ' ')}
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              Model: <span className="font-mono text-cyan-300">{result.model_name}</span>{' '}
              <span className="text-slate-500">v{result.model_version}</span> ·{' '}
              {formatDateTime(result.created_at)}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => navigate(`/copilot?analysis=${result.id}`)}
          >
            <Bot className="h-3.5 w-3.5" /> Ask Copilot
          </Button>
          {createdId ? (
            <Button variant="secondary" size="sm" onClick={() => navigate(`/incidents?id=${createdId}`)}>
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> View Incident
            </Button>
          ) : (
            <Button variant="primary" size="sm" loading={creating} onClick={handleEscalateIncident}>
              <ShieldAlert className="h-3.5 w-3.5" /> Create Incident
            </Button>
          )}
        </div>
      </div>

      {err && <p className="text-xs text-red-400">{err}</p>}

      {/* Confidence + explanation */}
      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3.5">
          <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" /> Model Confidence
          </div>
          <div className="mt-1 text-2xl font-bold text-slate-50">
            {result.confidence !== null && result.confidence !== undefined
              ? `${(result.confidence * 100).toFixed(1)}%`
              : 'N/A'}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500">
            {result.confidence_type.replace(/_/g, ' ')}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3.5 md:col-span-2">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">Assessment Explanation</div>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-200">{result.explanation}</p>
        </div>
      </div>

      {/* TreeSHAP Feature Contributions (XGBoost URL model) */}
      {rawContribs.length > 0 && (
        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
            Top TreeSHAP Feature Contributions (XGBoost)
          </h4>
          <div className="space-y-1.5">
            {rawContribs.slice(0, 6).map((c) => {
              const mag = Math.min(100, Math.abs(c.contribution) * 35);
              const pos = c.contribution > 0;
              return (
                <div key={c.feature} className="grid grid-cols-12 items-center gap-2 text-xs">
                  <span className="col-span-4 truncate font-mono text-slate-300 sm:col-span-3">
                    {c.feature}
                  </span>
                  <span className="col-span-2 text-right font-mono text-slate-500">
                    {c.value}
                  </span>
                  <div className="col-span-4 h-2 overflow-hidden rounded-full bg-slate-800 sm:col-span-5">
                    <div
                      className={pos ? 'h-full rounded-full bg-red-500/80' : 'h-full rounded-full bg-emerald-500/80'}
                      style={{ width: `${Math.max(4, mag)}%` }}
                    />
                  </div>
                  <span
                    className={`col-span-2 text-right font-mono ${pos ? 'text-red-400' : 'text-emerald-400'}`}
                  >
                    {c.contribution > 0 ? '+' : ''}
                    {c.contribution.toFixed(3)}
                  </span>
                </div>
              );
            })}
          </div>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Positive values push the model toward phishing classification; negative values push toward legitimate. Feature contributions explain model behavior and do not prove causation.
          </p>
        </div>
      )}

      {/* Evidence + Indicators */}
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            Supporting Evidence
          </h4>
          <div className="space-y-2">
            {(result.evidence || []).map((ev, i) => (
              <div
                key={`${ev.feature}-${i}`}
                className="flex items-start gap-2 rounded-lg border border-slate-800 bg-[#080B14]/60 p-2.5 text-xs"
              >
                <AlertCircle
                  className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${
                    ev.weight === 'high'
                      ? 'text-red-400'
                      : ev.weight === 'medium'
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                  }`}
                />
                <div>
                  <span className="font-mono font-medium text-slate-200">{ev.feature}</span>
                  <p className="mt-0.5 text-slate-400">{ev.observation}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="space-y-4">
          <div>
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              Recommended Defensive Actions
            </h4>
            <ul className="space-y-1.5">
              {(result.recommendations || []).map((rec, i) => (
                <li key={i} className="flex items-start gap-2 text-xs text-slate-300">
                  <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          </div>

          {result.indicators?.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                Extracted Indicators
              </h4>
              <div className="flex flex-wrap gap-1.5">
                {result.indicators.map((ind) => (
                  <Badge key={ind} className="border-slate-700 bg-slate-800/80 font-mono text-[10px] normal-case text-slate-200">
                    {ind}
                  </Badge>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Limitations */}
      {result.limitations?.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-3 text-xs text-slate-400">
          <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-300">
            <Info className="h-3.5 w-3.5 text-violet-400" /> Model Limitations & Caveats
          </div>
          <ul className="list-disc space-y-0.5 pl-5">
            {result.limitations.map((lim, i) => (
              <li key={i}>{lim}</li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}
