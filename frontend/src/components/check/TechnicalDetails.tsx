import { AlertCircle, Cpu, Info, ShieldCheck } from 'lucide-react';
import { Badge, RiskGauge, StatusBadge } from '@/components/ui/primitives';
import type { AnalysisRecord, AttackStory } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

interface Contribution {
  feature: string;
  value: number;
  contribution: number;
  direction: string;
}

/** Scores, model output and raw indicators, for people who want to verify a result. */
export function TechnicalDetails({ result }: { result: AnalysisRecord }) {
  const rawContribs = (
    (result.raw_result?.feature_contributions as Contribution[] | undefined) ||
    ((result.raw_result?.url as Record<string, unknown> | undefined)?.feature_contributions as
      | Contribution[]
      | undefined) ||
    []
  );

  const features = (result.raw_result?.features as Record<string, number> | undefined) ?? null;
  const log = result.raw_result?.log as { examples: Array<{ row: number; finding: string; source: string; score: number; text?: string }> } | undefined;
  const story = result.raw_result?.attack_story as AttackStory | null | undefined;

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-4">
        <RiskGauge score={result.model_status === 'unavailable' ? null : result.risk_score} />
        <div className="space-y-1 text-xs text-slate-400">
          <StatusBadge status={result.model_status} />
          <p>Model: <span className="font-mono text-cyan-300">{result.model_name}</span> v{result.model_version} · {formatDateTime(result.created_at)}</p>
          {story && <p>MITRE ATT&CK: {story.mitre}</p>}
        </div>
      </div>

      {/* Confidence + explanation */}
      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3.5">
          <div className="flex items-center gap-1.5 text-xs uppercase tracking-wider text-slate-400">
            <Cpu className="h-3.5 w-3.5 text-cyan-400" /> Score Certainty
          </div>
          <div className="mt-1 text-2xl font-bold text-slate-50">
            {result.confidence !== null && result.confidence !== undefined
              ? `${(result.confidence * 100).toFixed(1)}%`
              : 'N/A'}
          </div>
          <div className="mt-0.5 text-xs text-slate-400">
            {result.confidence_type.replace(/_/g, ' ')}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3.5 md:col-span-2">
          <div className="text-xs uppercase tracking-wider text-slate-400">Assessment Explanation</div>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-200">{result.explanation}</p>
        </div>
      </div>

      {log && log.examples.length > 0 && (
        <div className="overflow-x-auto">
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">Rows that stood out most</h4>
          <table className="w-full text-left text-xs text-slate-300">
            <thead className="text-slate-400"><tr><th className="py-1.5 pr-4">Row</th><th className="py-1.5 pr-4">Finding</th><th className="py-1.5 pr-4">From</th><th className="py-1.5 pr-4">Score</th><th className="py-1.5">Request</th></tr></thead>
            <tbody className="divide-y divide-slate-800/60">
              {log.examples.map((e) => (
                <tr key={e.row}><td className="py-1.5 pr-4">{e.row}</td><td className="py-1.5 pr-4">{e.finding}</td><td className="py-1.5 pr-4">{e.source || '-'}</td><td className="py-1.5 pr-4">{e.score}</td><td className="py-1.5 font-mono [overflow-wrap:anywhere]">{e.text ?? '-'}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TreeSHAP Feature Contributions (XGBoost URL model) */}
      {rawContribs.length > 0 && (
        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
            What moved the model score (TreeSHAP)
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
                  <span className="col-span-2 text-right font-mono text-slate-400">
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
          <p className="mt-1.5 text-xs text-slate-400">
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
                  <Badge key={ind} className="border-slate-700 bg-slate-800/80 font-mono text-xs normal-case text-slate-200">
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

      {features && (
        <div>
          <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-300">Address measurements</h4>
          <dl className="grid grid-cols-2 gap-x-6 text-xs sm:grid-cols-3">
            {['url_length', 'domain_length', 'subdomain_count', 'is_https', 'has_ip_literal', 'url_entropy', 'domain_entropy', 'digit_ratio_url', 'suspicious_keyword_count'].map((k) => (
              <div key={k} className="flex justify-between gap-2 border-b border-slate-800 py-1.5">
                <dt className="truncate font-mono text-slate-400">{k}</dt>
                <dd className="font-semibold text-slate-100">{features[k] == null ? '—' : Number.isInteger(features[k]) ? features[k] : features[k].toFixed(2)}</dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </div>
  );
}
