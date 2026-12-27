import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery } from '@tanstack/react-query';
import { ExternalLink, Globe, Search } from 'lucide-react';
import {
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
  SeverityBadge,
  StatusBadge,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { ThreatIndicator } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

interface SourceStatus {
  source: string;
  display_name: string;
  website: string;
  enabled: boolean;
  api_key_configured: boolean;
  status: string;
  notes: string;
}

interface LookupResult {
  indicator_type: string;
  value: string;
  intel_score: number | null;
  local_observations: ThreatIndicator[];
  external_results: Array<{
    source: string;
    status: string;
    reputation: string;
    message: string;
    retrieved_at: string;
  }>;
  privacy_notice: string;
}

export function ThreatIntelPage() {
  const [params] = useSearchParams();
  const [indType, setIndType] = useState<'url' | 'domain' | 'ip'>('domain');
  const [value, setValue] = useState(params.get('q') || '');
  const [authorize, setAuthorize] = useState(false);
  const [search, setSearch] = useState('');
  const [lookupRes, setLookupRes] = useState<LookupResult | null>(null);

  useEffect(() => {
    const q = params.get('q');
    if (q) setValue(q);
  }, [params]);

  const sources = useQuery({
    queryKey: ['intel-sources'],
    queryFn: () => apiRequest<{ sources: SourceStatus[] }>('/api/v1/intelligence/sources'),
  });

  const indicators = useQuery({
    queryKey: ['intel-indicators', search],
    queryFn: () =>
      apiRequest<{ items: ThreatIndicator[] }>(
        `/api/v1/intelligence/indicators?include_synthetic=true&search=${encodeURIComponent(search)}`,
      ),
  });

  const lookupMut = useMutation({
    mutationFn: () =>
      apiRequest<LookupResult>('/api/v1/intelligence/lookup', {
        method: 'POST',
        body: JSON.stringify({
          indicator_type: indType,
          value: value.trim(),
          authorize_external_lookup: authorize,
        }),
      }),
    onSuccess: setLookupRes,
  });

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Threat Intelligence"
        subtitle="Indicator reputation lookups with honest source attribution, SSRF guards, and zero fabricated feeds."
      />

      {/* Provider cards */}
      <div className="grid gap-3 md:grid-cols-3">
        {(sources.data?.sources || []).map((src) => (
          <Card key={src.source} className="space-y-2 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-slate-100">{src.display_name}</span>
              <StatusBadge status={src.status} />
            </div>
            <p className="text-xs text-slate-400">{src.notes}</p>
            <a
              href={src.website}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:underline"
            >
              Official site <ExternalLink className="h-3 w-3" />
            </a>
          </Card>
        ))}
      </div>

      {lookupMut.error && <ErrorBanner message={(lookupMut.error as Error).message} />}

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-100">Indicator Lookup</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (value.trim()) lookupMut.mutate();
          }}
          className="grid gap-3 sm:grid-cols-12"
        >
          <div className="sm:col-span-3">
            <Select
              value={indType}
              onChange={(e) => setIndType(e.target.value as 'url' | 'domain' | 'ip')}
            >
              <option value="domain">Domain</option>
              <option value="url">URL</option>
              <option value="ip">IP Address</option>
            </Select>
          </div>
          <div className="sm:col-span-7">
            <Input
              placeholder="example-auth.test or 198.51.100.42"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="sm:col-span-2">
            <Button type="submit" className="w-full" loading={lookupMut.isPending} disabled={!value.trim()}>
              <Search className="h-4 w-4" /> Lookup
            </Button>
          </div>
        </form>
        <label className="flex items-center gap-2 text-xs text-slate-400">
          <input
            type="checkbox"
            checked={authorize}
            onChange={(e) => setAuthorize(e.target.checked)}
            className="rounded border-slate-700 bg-slate-900 accent-cyan-400"
          />
          I authorize sending this indicator to enabled external threat-intelligence providers (private/reserved IPs are always blocked).
        </label>
      </Card>

      {lookupRes && (
        <Card className="space-y-4 border-cyan-500/25">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Lookup Results: <span className="font-mono text-cyan-300">{lookupRes.value}</span>
            </h3>
            <span className="text-xs text-slate-400">
              Intel Score: {lookupRes.intel_score !== null ? `${lookupRes.intel_score}/100` : 'Unavailable'}
            </span>
          </div>
          <div className="grid gap-3 md:grid-cols-3">
            {lookupRes.external_results.map((ext) => (
              <div
                key={ext.source}
                className="rounded-lg border border-slate-800 bg-[#080B14]/70 p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold uppercase text-slate-200">{ext.source}</span>
                  <StatusBadge status={ext.status} />
                </div>
                <p className="mt-1.5 text-slate-400">{ext.message}</p>
                <p className="mt-1 text-[10px] text-slate-500">
                  Checked: {formatDateTime(ext.retrieved_at)}
                </p>
              </div>
            ))}
          </div>
          {lookupRes.local_observations.length > 0 && (
            <p className="text-xs text-emerald-300">
              Matched {lookupRes.local_observations.length} stored local observation(s) in LYNX DB.
            </p>
          )}
          <p className="text-[11px] text-slate-500">{lookupRes.privacy_notice}</p>
        </Card>
      )}

      <Card>
        <div className="mb-3 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Stored Indicators</h2>
          <Input
            placeholder="Filter stored indicators..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="sm:w-64"
          />
        </div>
        {(indicators.data?.items || []).length === 0 ? (
          <EmptyState
            icon={<Globe className="h-5 w-5" />}
            title="No stored indicators match"
            description="Analyze URLs/emails or run authorized threat-intelligence lookups to populate indicator records."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Indicator</th>
                  <th className="py-2 pr-3">Reputation</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2">Retrieved</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(indicators.data?.items || []).map((ind) => (
                  <tr key={ind.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono uppercase text-cyan-300">
                      {ind.indicator_type}
                    </td>
                    <td className="max-w-[280px] truncate py-2.5 pr-3 font-mono text-slate-200">
                      <span className="mr-1.5">{ind.indicator_value}</span>
                      {ind.is_synthetic && <SyntheticBadge />}
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={ind.reputation} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <SeverityBadge severity={ind.severity} />
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">{ind.source}</td>
                    <td className="whitespace-nowrap py-2.5 text-slate-400">
                      {formatDateTime(ind.retrieved_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
