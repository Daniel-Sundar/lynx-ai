import React, { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { FileUp, Layers, MailWarning, Radar, UploadCloud } from 'lucide-react';
import { CheckResult } from '@/components/check/CheckResult';
import {
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  Textarea,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';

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
      void qc.invalidateQueries({ queryKey: ['checks'] });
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
      void qc.invalidateQueries({ queryKey: ['checks'] });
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
        title="Detailed check"
        subtitle="Check a link and a message together, add the sender, or ask outside services."
        action={
          <Button variant="secondary" size="sm" onClick={fillSyntheticSample}>
            Fill in an example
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
          <Layers className="h-3.5 w-3.5" /> Link and message
        </button>
        <button
          onClick={() => setTab('file')}
          className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-xs font-medium transition ${
            tab === 'file'
              ? 'border-cyan-500/45 bg-cyan-500/15 text-cyan-300'
              : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-100'
          }`}
        >
          <FileUp className="h-3.5 w-3.5" /> File
        </button>
      </div>

      {errMsg && <ErrorBanner message={errMsg} />}

      {tab === 'combined' ? (
        <Card className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label htmlFor="threatscanner-link-optional-never-opened" className="mb-1.5 block text-xs font-medium text-slate-300">
                Link (optional, never opened)
              </label>
              <Input id="threatscanner-link-optional-never-opened"
                placeholder="http://example-login.test/verify"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="threatscanner-sender-optional" className="mb-1.5 block text-xs font-medium text-slate-300">
                Sender (optional)
              </label>
              <Input id="threatscanner-sender-optional"
                placeholder="alerts@example-notify.test"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
              />
            </div>
          </div>
          <div>
            <label htmlFor="threatscanner-subject-optional" className="mb-1.5 block text-xs font-medium text-slate-300">
              Subject (optional)
            </label>
            <Input id="threatscanner-subject-optional"
              placeholder="e.g., Urgent: Password Expiration Notice"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="threatscanner-message-optional" className="mb-1.5 block text-xs font-medium text-slate-300">
              Message (optional)
            </label>
            <Textarea id="threatscanner-message-optional"
              rows={5}
              placeholder="Paste the message"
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
              Also ask outside services about the link (only if your administrator set them up)
            </label>
            <Button
              loading={combinedMut.isPending}
              disabled={!url.trim() && !body.trim()}
              onClick={() => combinedMut.mutate()}
            >
              <Radar className="h-4 w-4" /> Check it
            </Button>
          </div>
        </Card>
      ) : (
        <Card className="space-y-4">
          <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700/80 bg-[#080B14]/70 p-8 text-center">
            <UploadCloud className="mb-2 h-8 w-8 text-cyan-400" />
            <p className="text-sm font-medium text-slate-100">
              Choose a saved email or text file (.eml, .txt, .csv, .json, .log, .md)
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Max 5 MB. Files are only read as text, never run.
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
              <MailWarning className="h-4 w-4" /> Check it
            </Button>
          </div>
        </Card>
      )}

      {result && <CheckResult key={result.id} result={result} />}
    </div>
  );
}
