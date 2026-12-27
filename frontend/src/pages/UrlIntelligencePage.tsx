import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Link2, Shield } from 'lucide-react';
import { AnalysisResultCard } from '@/components/threat/AnalysisResultCard';
import { Button, Card, ErrorBanner, Input, SectionHeader } from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';

export function UrlIntelligencePage() {
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [url, setUrl] = useState(params.get('q') || '');
  const [enrich, setEnrich] = useState(false);
  const [result, setResult] = useState<AnalysisRecord | null>(null);

  useEffect(() => {
    const q = params.get('q');
    if (q) setUrl(q);
  }, [params]);

  const scanMut = useMutation({
    mutationFn: () =>
      apiRequest<AnalysisRecord>('/api/v1/ai/analyze-url', {
        method: 'POST',
        body: JSON.stringify({ url: url.trim(), enrich_intelligence: enrich }),
      }),
    onSuccess: (data) => {
      setResult(data);
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const features = (result?.raw_result?.features as Record<string, number> | undefined) || null;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="URL Intelligence"
        subtitle="SSRF-safe lexical phishing classification powered by XGBoost (trained on UCI PhiUSIIL) with TreeSHAP explanations."
        action={
          <div className="flex gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setUrl('http://203.0.113.19/microsoft-sso/login/verify.php?id=94')}
            >
              Phishing Sample
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setUrl('https://docs.python.org/3/library/urllib.parse.html')}
            >
              Legit Sample
            </Button>
          </div>
        }
      />

      <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/5 px-4 py-2.5 text-xs text-slate-300">
        <Shield className="mr-1.5 inline h-3.5 w-3.5 text-cyan-400" />
        <strong>SSRF-Safe Guarantee:</strong> Submitted URLs are <em>never</em> fetched or opened by the backend. Private, loopback, link-local, and reserved IPs are blocked before any optional intelligence call.
      </div>

      {scanMut.error && <ErrorBanner message={(scanMut.error as Error).message} />}

      <Card className="space-y-4">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (url.trim()) scanMut.mutate();
          }}
          className="flex flex-col gap-3 sm:flex-row"
        >
          <Input
            placeholder="https://example.org/login or http://203.0.113.19/verify.php"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="flex-1 font-mono text-xs"
          />
          <Button type="submit" loading={scanMut.isPending} disabled={!url.trim()}>
            <Link2 className="h-4 w-4" /> Analyze URL
          </Button>
        </form>
        <label className="flex items-center gap-2 text-xs text-slate-400">
          <input
            type="checkbox"
            checked={enrich}
            onChange={(e) => setEnrich(e.target.checked)}
            className="rounded border-slate-700 bg-slate-900 accent-cyan-400"
          />
          Enrich with configured external Threat Intelligence providers (URLhaus / PhishTank / VirusTotal)
        </label>
      </Card>

      {result && (
        <>
          <AnalysisResultCard result={result} />

          {features && (
            <Card>
              <h3 className="mb-3 text-sm font-semibold text-slate-100">
                Extracted Lexical & Structural Features (Pure Raw-URL Parity)
              </h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-5">
                {[
                  ['url_length', features.url_length],
                  ['domain_length', features.domain_length],
                  ['subdomain_count', features.subdomain_count],
                  ['is_https', features.is_https ? 'Yes' : 'No'],
                  ['has_ip_literal', features.has_ip_literal ? 'Yes' : 'No'],
                  ['url_entropy', features.url_entropy?.toFixed(2)],
                  ['domain_entropy', features.domain_entropy?.toFixed(2)],
                  ['digit_ratio_url', features.digit_ratio_url?.toFixed(2)],
                  ['suspicious_keywords', features.suspicious_keyword_count],
                  ['is_suspicious_tld', features.is_suspicious_tld ? 'Yes' : 'No'],
                ].map(([label, val]) => (
                  <div
                    key={String(label)}
                    className="rounded-lg border border-slate-800 bg-[#080B14]/70 px-3 py-2"
                  >
                    <div className="truncate font-mono text-[10px] text-slate-500">{label}</div>
                    <div className="mt-0.5 text-sm font-semibold text-slate-100">{val ?? '—'}</div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
