import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bot, Plus, Send, ShieldCheck, User as UserIcon } from 'lucide-react';
import {
  Badge,
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
  StatusBadge,
} from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord, CopilotMessage, Incident } from '@/types/api';

const QUICK_PROMPTS = [
  'Prioritize my current SOC alerts and open incidents',
  'How should I triage a suspicious phishing email?',
  'Explain how to investigate an Isolation Forest anomaly safely',
  'Summarize URL lexical indicators and HTTPS caveats',
];

export function CopilotPage() {
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [analysisCtx, setAnalysisCtx] = useState(params.get('analysis') || '');
  const [incidentCtx, setIncidentCtx] = useState(params.get('incident') || '');
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [activeProvider, setActiveProvider] = useState<string>('deterministic_fallback');

  useEffect(() => {
    const a = params.get('analysis');
    if (a) setAnalysisCtx(a);
    const inc = params.get('incident');
    if (inc) setIncidentCtx(inc);
  }, [params]);

  const convosQuery = useQuery({
    queryKey: ['copilot-conversations'],
    queryFn: () =>
      apiRequest<{ items: Array<{ id: string; title: string; provider_used: string; messages_count: number }> }>(
        '/api/v1/copilot/conversations',
      ),
  });

  const analysesQuery = useQuery({
    queryKey: ['copilot-analyses'],
    queryFn: () => apiRequest<{ items: AnalysisRecord[] }>('/api/v1/ai/analyses?limit=20'),
  });

  const incidentsQuery = useQuery({
    queryKey: ['copilot-incidents'],
    queryFn: () => apiRequest<{ items: Incident[] }>('/api/v1/incidents'),
  });

  const loadConversation = async (id: string) => {
    const data = await apiRequest<{
      id: string;
      provider_used: string;
      messages: CopilotMessage[];
      context_analysis_id?: string | null;
      context_incident_id?: string | null;
    }>(`/api/v1/copilot/conversations/${id}`);
    setConversationId(data.id);
    setActiveProvider(data.provider_used);
    setMessages(data.messages);
    if (data.context_analysis_id) setAnalysisCtx(data.context_analysis_id);
    if (data.context_incident_id) setIncidentCtx(data.context_incident_id);
  };

  const chatMut = useMutation({
    mutationFn: (text: string) =>
      apiRequest<{ conversation_id: string; provider: string; message: CopilotMessage }>(
        '/api/v1/copilot/chat',
        {
          method: 'POST',
          body: JSON.stringify({
            message: text,
            conversation_id: conversationId || undefined,
            context_analysis_id: analysisCtx || undefined,
            context_incident_id: incidentCtx || undefined,
          }),
        },
      ),
    onMutate: (text) => {
      setMessages((prev) => [
        ...prev,
        {
          id: `temp-${Date.now()}`,
          role: 'user',
          content: text,
          provider: 'user',
          citations: [],
          safety_notes: [],
        },
      ]);
      setInput('');
    },
    onSuccess: (res) => {
      setConversationId(res.conversation_id);
      setActiveProvider(res.provider);
      setMessages((prev) => [...prev, res.message]);
      void qc.invalidateQueries({ queryKey: ['copilot-conversations'] });
    },
  });

  const startNewChat = () => {
    setConversationId(null);
    setMessages([]);
  };

  return (
    <div className="space-y-5">
      <SectionHeader
        title="AI Security Copilot"
        subtitle="Evidence-grounded cybersecurity assistant with prompt-injection defense and zero fabricated claims."
        action={
          <div className="flex items-center gap-2">
            <StatusBadge status={activeProvider === 'deterministic_fallback' ? 'fallback_active' : 'configured'} />
            <Button variant="secondary" size="sm" onClick={startNewChat}>
              <Plus className="h-3.5 w-3.5" /> New Thread
            </Button>
          </div>
        }
      />

      <div className="grid gap-4 lg:grid-cols-4">
        {/* Sidebar: History & Context Binding */}
        <Card className="space-y-4">
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Ground in Analysis
            </div>
            <Select value={analysisCtx} onChange={(e) => setAnalysisCtx(e.target.value)}>
              <option value="">None (SOC overview)</option>
              {(analysesQuery.data?.items || []).map((a) => (
                <option key={a.id} value={a.id}>
                  [{a.analysis_type}] {a.input_summary.slice(0, 34)}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Ground in Incident
            </div>
            <Select value={incidentCtx} onChange={(e) => setIncidentCtx(e.target.value)}>
              <option value="">None</option>
              {(incidentsQuery.data?.items || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.title.slice(0, 38)}
                </option>
              ))}
            </Select>
          </div>
          <div className="border-t border-slate-800 pt-3">
            <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Saved Conversations
            </div>
            <div className="max-h-64 space-y-1.5 overflow-y-auto">
              {(convosQuery.data?.items || []).length === 0 ? (
                <p className="text-xs text-slate-500">No threads yet.</p>
              ) : (
                (convosQuery.data?.items || []).map((c) => (
                  <button
                    key={c.id}
                    onClick={() => void loadConversation(c.id)}
                    className={`w-full rounded-lg border px-2.5 py-2 text-left text-xs transition ${
                      conversationId === c.id
                        ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                        : 'border-slate-800 bg-[#080B14]/60 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="truncate font-medium">{c.title}</div>
                    <div className="mt-0.5 text-[10px] text-slate-500">
                      {c.messages_count} msgs · {c.provider_used}
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </Card>

        {/* Chat Area */}
        <Card className="flex h-[560px] flex-col lg:col-span-3">
          <div className="mb-3 flex items-center gap-2 rounded-lg border border-cyan-500/20 bg-cyan-500/5 px-3 py-2 text-[11px] text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
            Untrusted emails/URLs/logs are isolated from instructions. Copilot never claims scans or containment actions occurred when they were only recommended.
          </div>

          {chatMut.error && (
            <div className="mb-2">
              <ErrorBanner message={(chatMut.error as Error).message} />
            </div>
          )}

          <div className="flex-1 space-y-3 overflow-y-auto pr-1">
            {messages.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <Bot className="mb-3 h-10 w-10 text-cyan-400/80" />
                <h3 className="text-sm font-semibold text-slate-100">LYNX AI Copilot Ready</h3>
                <p className="mt-1 max-w-md text-xs text-slate-400">
                  Ask about threats, select an analysis/incident on the left, or try a quick prompt below.
                </p>
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  {QUICK_PROMPTS.map((q) => (
                    <button
                      key={q}
                      onClick={() => chatMut.mutate(q)}
                      className="rounded-lg border border-slate-700 bg-slate-900/70 px-3 py-1.5 text-xs text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-200"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((m) => (
                <div
                  key={m.id}
                  className={`flex gap-3 ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}
                >
                  {m.role !== 'user' && (
                    <div className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
                      <Bot className="h-4 w-4" />
                    </div>
                  )}
                  <div
                    className={`max-w-[82%] rounded-xl border px-4 py-3 text-xs leading-relaxed whitespace-pre-wrap ${
                      m.role === 'user'
                        ? 'border-violet-500/35 bg-violet-500/15 text-slate-100'
                        : 'border-slate-800 bg-[#080B14]/85 text-slate-200'
                    }`}
                  >
                    {m.content}
                    {(m.citations?.length > 0 || m.safety_notes?.length > 0) && (
                      <div className="mt-2.5 flex flex-wrap gap-1.5 border-t border-slate-800/80 pt-2">
                        {m.citations?.map((c) => (
                          <Badge key={c} className="border-cyan-500/25 bg-cyan-500/10 text-[10px] font-mono normal-case text-cyan-300">
                            {c}
                          </Badge>
                        ))}
                        {m.safety_notes?.map((s, i) => (
                          <span key={i} className="text-[10px] text-slate-500">
                            {s}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  {m.role === 'user' && (
                    <div className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-violet-500/20 text-violet-300">
                      <UserIcon className="h-4 w-4" />
                    </div>
                  )}
                </div>
              ))
            )}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (input.trim() && !chatMut.isPending) chatMut.mutate(input.trim());
            }}
            className="mt-3 flex gap-2 border-t border-slate-800 pt-3"
          >
            <Input
              placeholder="Ask LYNX AI Copilot to explain evidence or draft response steps..."
              value={input}
              onChange={(e) => setInput(e.target.value)}
            />
            <Button type="submit" loading={chatMut.isPending} disabled={!input.trim()}>
              <Send className="h-4 w-4" /> Send
            </Button>
          </form>
        </Card>
      </div>
    </div>
  );
}
