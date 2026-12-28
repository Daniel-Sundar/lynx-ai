import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Bot, Plus, Send, User as UserIcon } from 'lucide-react';
import {
  Button,
  Card,
  ErrorBanner,
  Input,
  SectionHeader,
  Select,
} from '@/components/ui/primitives';
import { RichText } from '@/components/ui/RichText';
import { titleOf } from '@/lib/plain';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord, CopilotMessage, Incident } from '@/types/api';

const QUICK_PROMPTS = [
  'I clicked a bad link. What now?',
  'How do I spot a fake message?',
  'How can I tell if a link is safe?',
  'What needs my attention first?',
];

export function CopilotPage() {
  const qc = useQueryClient();
  const [params] = useSearchParams();
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [analysisCtx, setAnalysisCtx] = useState(params.get('analysis') || '');
  const [incidentCtx, setIncidentCtx] = useState(params.get('incident') || '');
  const [input, setInput] = useState('');
  const [messages, setMessages] = useState<CopilotMessage[]>([]);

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
        title="Get help"
        subtitle="Ask in your own words. No question is too simple."
        action={
          messages.length > 0 && <Button variant="secondary" onClick={startNewChat}><Plus className="h-4 w-4" /> New question</Button>
        }
      />

      <div className="grid gap-4 lg:grid-cols-4">
        {/* Sidebar: History & Context Binding */}
        <Card className="order-2 space-y-4 lg:order-1">
          <div className="space-y-2">
            <div className="text-sm font-medium text-slate-200">
              Talk about a check
            </div>
            <Select value={analysisCtx} onChange={(e) => setAnalysisCtx(e.target.value)}>
              <option value="">Nothing in particular</option>
              {(analysesQuery.data?.items || []).map((a) => (
                <option key={a.id} value={a.id}>
                  {titleOf(a).slice(0, 40)}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-2">
            <div className="text-sm font-medium text-slate-200">
              Talk about a case
            </div>
            <Select value={incidentCtx} onChange={(e) => setIncidentCtx(e.target.value)}>
              <option value="">Nothing in particular</option>
              {(incidentsQuery.data?.items || []).map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.title.slice(0, 38)}
                </option>
              ))}
            </Select>
          </div>
          <div className="border-t border-slate-800 pt-3">
            <div className="mb-2 text-sm font-medium text-slate-200">
              Earlier questions
            </div>
            <div className="max-h-64 space-y-1.5 overflow-y-auto">
              {(convosQuery.data?.items || []).length === 0 ? (
                <p className="text-xs text-slate-400">None yet.</p>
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
                    <div className="mt-0.5 text-xs text-slate-400">
                      {c.messages_count} messages
                    </div>
                  </button>
                ))
              )}
            </div>
          </div>
        </Card>

        {/* Chat Area */}
        <Card className="order-1 flex h-[70vh] min-h-[420px] flex-col lg:order-2 lg:col-span-3">
          {chatMut.error && (
            <div className="mb-2">
              <ErrorBanner message={(chatMut.error as Error).message} />
            </div>
          )}

          <div className="flex-1 space-y-3 overflow-y-auto pr-1">
            {messages.length === 0 ? (
              <div className="flex h-full flex-col items-center justify-center text-center">
                <Bot className="mb-3 h-10 w-10 text-cyan-400/80" />
                <h3 className="text-lg font-semibold text-slate-100">How can I help?</h3>
                <p className="mt-1 max-w-md text-sm text-slate-300">
                  Type a question below, or pick one of these.
                </p>
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  {QUICK_PROMPTS.map((q) => (
                    <button
                      key={q}
                      onClick={() => chatMut.mutate(q)}
                      className="rounded-lg border border-slate-700 bg-slate-900/70 min-h-[44px] px-4 text-sm text-slate-200 transition hover:border-cyan-500/40 hover:text-cyan-200"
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
                    className={`max-w-[82%] rounded-xl border px-4 py-3 text-sm leading-relaxed [overflow-wrap:anywhere] ${
                      m.role === 'user'
                        ? 'border-violet-500/35 bg-violet-500/15 text-slate-100'
                        : 'border-slate-800 bg-[#080B14]/85 text-slate-200'
                    }`}
                  >
                    {m.role === 'user' ? <span className="whitespace-pre-wrap">{m.content}</span> : <RichText text={m.content} />}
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

          {chatMut.isPending && <p className="pt-2 text-sm text-slate-400" role="status">Writing an answer…</p>}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (input.trim() && !chatMut.isPending) chatMut.mutate(input.trim());
            }}
            className="mt-3 flex gap-2 border-t border-slate-800 pt-3"
          >
            <Input
              aria-label="Your question"
              className="min-h-[48px]"
              placeholder="Type your question"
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
