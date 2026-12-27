import React, { useState } from 'react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { MailWarning, ShieldCheck } from 'lucide-react';
import { AnalysisResultCard } from '@/components/threat/AnalysisResultCard';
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

const emailSchema = z.object({
  subject: z.string().max(500).optional(),
  sender: z.string().max(255).optional(),
  body: z.string().min(3, 'Enter the email body content to analyze').max(30000),
  urls_text: z.string().optional(),
});

type EmailForm = z.infer<typeof emailSchema>;

export function EmailIntelligencePage() {
  const qc = useQueryClient();
  const [result, setResult] = useState<AnalysisRecord | null>(null);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<EmailForm>({ resolver: zodResolver(emailSchema) });

  const scanMut = useMutation({
    mutationFn: (values: EmailForm) => {
      const urls = (values.urls_text || '')
        .split(/[\n,\s]+/)
        .map((u) => u.trim())
        .filter(Boolean);
      return apiRequest<AnalysisRecord>('/api/v1/ai/analyze-email', {
        method: 'POST',
        body: JSON.stringify({
          subject: values.subject || '',
          sender: values.sender || undefined,
          body: values.body,
          urls,
        }),
      });
    },
    onSuccess: (data) => {
      setResult(data);
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
    },
  });

  const loadPhishSample = () => {
    setValue('subject', 'FINAL NOTICE: Your Account Will Be Suspended in 2 Hours');
    setValue('sender', 'it-security-desk@gmail.com');
    setValue(
      'body',
      'Dear User, We noticed unauthorized login activity on your corporate mailbox. Verify your account and reset your password immediately to prevent permanent deactivation. Click the link below: http://verify-login.example-auth.test/reset',
    );
    setValue('urls_text', 'http://verify-login.example-auth.test/reset');
  };

  const loadLegitSample = () => {
    setValue('subject', 'Architecture Review Meeting Notes — Thursday');
    setValue('sender', 'maya.chen@company.example');
    setValue(
      'body',
      'Hi everyone, thanks for joining the sprint planning session today. I uploaded the revised API schema diagram to our internal workspace and listed next week tasks. Let me know if you have any edits before Friday.',
    );
    setValue('urls_text', '');
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Email Intelligence"
        subtitle="Phishing and social-engineering detection powered by fine-tuned DistilBERT NLP + interpretable linguistic evidence."
        action={
          <div className="flex gap-2">
            <Button variant="secondary" size="sm" onClick={loadPhishSample}>
              Phishing Sample
            </Button>
            <Button variant="secondary" size="sm" onClick={loadLegitSample}>
              Legit Sample
            </Button>
          </div>
        }
      />

      <div className="rounded-lg border border-violet-500/25 bg-violet-500/5 px-4 py-2.5 text-xs text-slate-300">
        <ShieldCheck className="mr-1.5 inline h-3.5 w-3.5 text-violet-400" />
        LYNX AI never marks an email malicious solely due to urgent language. NLP predictions are presented alongside social-engineering indicators, sender observations, and explicit limitations.
      </div>

      {scanMut.error && <ErrorBanner message={(scanMut.error as Error).message} />}

      <Card>
        <form onSubmit={handleSubmit((vals) => scanMut.mutate(vals))} className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Subject</label>
              <Input placeholder="Subject line" {...register('subject')} />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">
                Sender Address (optional)
              </label>
              <Input placeholder="sender@example.test" {...register('sender')} />
            </div>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Email Body</label>
            <Textarea rows={7} placeholder="Paste raw email message content..." {...register('body')} />
            {errors.body && <p className="mt-1 text-xs text-red-400">{errors.body.message}</p>}
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Associated URLs (optional, one per line)
            </label>
            <Textarea rows={2} placeholder="https://..." {...register('urls_text')} />
          </div>
          <div className="flex justify-end">
            <Button type="submit" loading={scanMut.isPending}>
              <MailWarning className="h-4 w-4" /> Analyze Email with DistilBERT
            </Button>
          </div>
        </form>
      </Card>

      {result && <AnalysisResultCard result={result} />}
    </div>
  );
}
