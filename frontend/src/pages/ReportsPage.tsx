import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileJson, FileText, Plus } from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
  SyntheticBadge,
} from '@/components/ui/primitives';
import { apiRequest, downloadProtectedFile } from '@/services/api';
import type { ReportRecord } from '@/types/api';
import { formatBytes, formatDateTime } from '@/lib/utils';

export function ReportsPage() {
  const qc = useQueryClient();
  const [title, setTitle] = useState('');
  const [reportType, setReportType] = useState<'executive' | 'incident' | 'analysis' | 'threat_summary'>('executive');
  const [format, setFormat] = useState<'pdf' | 'json'>('pdf');
  const [includeSynthetic, setIncludeSynthetic] = useState(true);
  const [dlError, setDlError] = useState<string | null>(null);

  const reportsQuery = useQuery({
    queryKey: ['reports'],
    queryFn: () => apiRequest<{ items: ReportRecord[] }>('/api/v1/reports'),
  });

  const genMut = useMutation({
    mutationFn: () =>
      apiRequest<ReportRecord>('/api/v1/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim() || undefined,
          report_type: reportType,
          format,
          include_synthetic: includeSynthetic,
        }),
      }),
    onSuccess: () => {
      setTitle('');
      void qc.invalidateQueries({ queryKey: ['reports'] });
    },
  });

  const handleDownload = async (r: ReportRecord) => {
    setDlError(null);
    try {
      await downloadProtectedFile(
        `/api/v1/reports/${r.id}/download`,
        `${r.title.toLowerCase().replace(/[^a-z0-9]+/g, '_')}.${r.format}`,
      );
    } catch (e) {
      setDlError(e instanceof Error ? e.message : 'Download failed.');
    }
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Reports"
        subtitle="Download a summary to share or keep."
      />

      {(genMut.error || dlError) && (
        <ErrorBanner message={((genMut.error as Error | null)?.message || dlError) as string} />
      )}

      <Card className="space-y-4">
        <h2 className="text-sm font-semibold text-slate-100">New report</h2>
        <div className="grid gap-3 md:grid-cols-4">
          <div className="md:col-span-2">
            <label htmlFor="reports-title-optional" className="mb-1 block text-xs text-slate-400">Title (optional)</label>
            <Input id="reports-title-optional"
              placeholder="For example: Weekly summary"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="reports-type" className="mb-1 block text-xs text-slate-400">Type</label>
            <Select id="reports-type"
              value={reportType}
              onChange={(e) => setReportType(e.target.value as typeof reportType)}
            >
              <option value="executive">Short summary</option>
              <option value="incident">Cases</option>
              <option value="analysis">Checks</option>
              <option value="threat_summary">Threats</option>
            </Select>
          </div>
          <div>
            <label htmlFor="reports-format" className="mb-1 block text-xs text-slate-400">Format</label>
            <Select id="reports-format" value={format} onChange={(e) => setFormat(e.target.value as 'pdf' | 'json')}>
              <option value="pdf">PDF</option>
              <option value="json">Data file (JSON)</option>
            </Select>
          </div>
        </div>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={includeSynthetic}
              onChange={(e) => setIncludeSynthetic(e.target.checked)}
              className="accent-cyan-400"
            />
            Include example records
          </label>
          <Button loading={genMut.isPending} onClick={() => genMut.mutate()}>
            <Plus className="h-4 w-4" /> Create report
          </Button>
        </div>
      </Card>

      <Card>
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Your reports</h2>
        {(reportsQuery.data?.items || []).length === 0 ? (
          <EmptyState
            icon={<FileText className="h-5 w-5" />}
            title="No reports yet"
            description="Create your first one above."
          />
        ) : (
          <div className="space-y-2.5">
            {(reportsQuery.data?.items || []).map((r) => (
              <div
                key={r.id}
                className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#080B14]/70 p-4 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-start gap-3">
                  <div className="rounded-lg bg-slate-800/80 p-2 text-cyan-400">
                    {r.format === 'pdf' ? <FileText className="h-4 w-4" /> : <FileJson className="h-4 w-4" />}
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-slate-100">{r.title}</span>
                      <Badge className="border-cyan-500/25 bg-cyan-500/10 text-xs text-cyan-300">
                        {r.format.toUpperCase()}
                      </Badge>
                      {r.is_synthetic_included && <SyntheticBadge />}
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      {r.report_type} · {formatBytes(r.file_size_bytes)} · {formatDateTime(r.created_at)}
                    </p>
                  </div>
                </div>
                <Button variant="secondary" size="sm" onClick={() => void handleDownload(r)}>
                  <Download className="h-3.5 w-3.5" /> Download
                </Button>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
