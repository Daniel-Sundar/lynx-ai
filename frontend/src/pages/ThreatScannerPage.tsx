import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileUp, Layers, MailWarning, Radar, UploadCloud } from 'lucide-react';
import { AnalysisResultCard } from '@/components/threat/AnalysisResultCard';
import {
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  SeverityBadge,
  SyntheticBadge,
  Textarea,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';
import { formatDateTime } from '@/lib/utils';

export function ThreatScannerPage() {
  const qc = useQueryClient();
  const [tab, setTab] = useState<'combined' | 'file'>('combined');
  const [url, setUrl] = useState('');
  const [subject, setSubject] = useState('');
  const [sender, setSender] = useState('');
  const [body, setBody] = useState('');
  const [enrich, setEnrich] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [result, setResult] = useState<AnalysisRecord | null>(null);

  const history = useQuery({
    queryKey: ['analyses-history'],
    queryFn: () => apiRequest<{ items: AnalysisRecord[] }>('/api/v1/ai/analyses?limit=12'),
  });

  const combinedMut = useMutation({
    mutationFn: () =>
      apiRequest<AnalysisRecord>('/api/v1/ai/analyze-combined', {
        method: 'POST',
        body: JSON.stringify({
          url: url.trim() || undefined,
          email_subject: subject.trim() || undefined,
          email_sender: sender.trim() || undefined,
          email_body: body.trim() || undefined,
          enrich_intelligence: enrich,
        }),
      }),
    onSuccess: (data) => {
      setResult(data);
      void qc.invalidateQueries({ queryKey: ['analyses-history'] });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const fileMut = useMutation({
    mutationFn: async () => {
      if (!selectedFile) throw new Error('Choose a supported text file first.');
      const fd = new FormData();
      fd.append('file', selectedFile);
      return apiRequest<AnalysisRecord>('/api/v1/ai/analyze-file', {
        method: 'POST',
        body: fd,
      });
    },
    onSuccess: (data) => {
      setResult(data);
      void qc.invalidateQueries({ queryKey: ['analyses-history'] });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const fillSyntheticSample = () => {
    setUrl('http://secure-login-verify.example-auth.test/account/reset');
    setSender('helpdesk@example-notify.test');
    setSubject('URGENT: Action Required — Verify Your Account');
    setBody(
      'Dear User, Your account will be suspended within 2 hours unless you confirm your credentials immediately at http://secure-login-verify.example-auth.test/account/reset.',
    );
  };

  const errMsg =
    (combinedMut.error as Error | null)?.message || (fileMut.error as Error | null)?.message;

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI Threat Scanner"
        subtitle="Unified multi-signal threat assessment combining XGBoost, DistilBERT, Risk Engine, and safe plain-text file inspection."
        action={
          <Button variant="secondary" size="sm" onClick={fillSyntheticSample}>
            Load Synthetic Sample
          </Button>
        }
      />

      <div className="flex gap-2">
        <button
          onClick={() => setTab('combined')}
          className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-medium transition ${
            tab === 'combined'
              ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-300'
              : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-100'
          }`}
        >
          <Layers className="h-3.5 w-3.5" /> Combined URL + Email / Text
        </button>
        <button
          onClick={() => setTab('file')}
          className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-medium transition ${
            tab === 'file'
              ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-300'
              : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-100'
          }`}
        >
          <FileUp className="h-3.5 w-3.5" /> Safe File Inspection
        </button>
      </div>

      {errMsg && <ErrorBanner message={errMsg} />}

      {tab === 'combined' ? (
        <Card className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Suspicious URL (optional — never fetched)
              </label>
              <Input
                placeholder="http://example-login.test/verify"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Sender Address (optional)
              </label>
              <Input
                placeholder="alerts@example-notify.test"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
              />
            </div>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Email Subject (optional)
            </label>
            <Input
              placeholder="e.g., Urgent: Password Expiration Notice"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Email Body or Suspicious Text (optional)
            </label>
            <Textarea
              rows={5}
              placeholder="Paste suspicious email content or security text to analyze with DistilBERT..."
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <label className="flex items-center gap-2 text-xs text-slate-400">
              <input
                type="checkbox"
                checked={enrich}
                onChange={(e) => setEnrich(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 accent-cyan-400"
              />
              Authorize optional external threat-intel lookup (only runs if server keys enabled)
            </label>
            <Button
              loading={combinedMut.isPending}
              disabled={!url.trim() && !body.trim()}
              onClick={() => combinedMut.mutate()}
            >
              <Radar className="h-4 w-4" /> Run Multi-Signal Scan
            </Button>
          </div>
        </Card>
      ) : (
        <Card className="space-y-4">
          <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700/80 bg-[#080B14]/70 p-8 text-center">
            <UploadCloud className="mb-2 h-8 w-8 text-cyan-400" />
            <p className="text-sm font-medium text-slate-100">
              Upload plain-text file containing indicators (`.txt`, `.eml`, `.csv`, `.json`, `.log`, `.md`)
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Max 5 MB. Files are NEVER executed or rendered — only plain text, URLs, emails, and IPs are extracted safely.
            </p>
            <input
              type="file"
              accept=".txt,.eml,.csv,.json,.log,.md"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="mt-4 text-xs text-slate-300 file:mr-3 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-cyan-300 hover:file:bg-cyan-500/30"
            />
            {selectedFile && (
              <p className="mt-2 font-mono text-xs text-cyan-300">
                Selected: {selectedFile.name} ({(selectedFile.size / 1024).toFixed(1)} KB)
              </p>
            )}
          </div>
          <div className="flex justify-end">
            <Button
              loading={fileMut.isPending}
              disabled={!selectedFile}
              onClick={() => fileMut.mutate()}
            >
              <MailWarning className="h-4 w-4" /> Extract & Analyze Safely
            </Button>
          </div>
        </Card>
      )}

      {result && <AnalysisResultCard result={result} />}

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Recent Saved Analyses</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[10px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Summary</th>
                <th className="py-2 pr-3">Classification</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(history.data?.items || []).map((item) => (
                <tr
                  key={item.id}
                  onClick={() => setResult(item)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="py-2.5 pr-3 font-mono text-cyan-300">{item.analysis_type}</td>
                  <td className="max-w-[280px] truncate py-2.5 pr-3 text-slate-200">
                    <span className="mr-1.5">{item.input_summary}</span>
                    {item.is_synthetic && <SyntheticBadge />}
                  </td>
                  <td className="py-2.5 pr-3 capitalize text-slate-300">
                    {item.classification.replace(/_/g, ' ')}
                  </td>
                  <td className="py-2.5 pr-3 font-semibold text-slate-100">
                    {Math.round(item.risk_score)}
                  </td>
                  <td className="py-2.5 pr-3">
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td className="whitespace-nowrap py-2.5 text-slate-400">
                    {formatDateTime(item.created_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
