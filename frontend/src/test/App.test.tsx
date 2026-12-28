import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthProvider, useAuth } from '@/hooks/useAuth';
import { LoginPage } from '@/pages/LoginPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { CheckResult } from '@/components/check/CheckResult';
import { RichText } from '@/components/ui/RichText';
import { detect, levelOf, reasonsFor, VERDICTS } from '@/lib/plain';
import { RiskGauge } from '@/components/ui/primitives';
import { apiRequest, clearStoredTokens, setStoredTokens } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';

const respond = (body: unknown, status = 200) =>
  vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));
const show = (ui: React.ReactNode) =>
  render(<AuthProvider><MemoryRouter>{ui}</MemoryRouter></AuthProvider>);

beforeEach(() => vi.stubGlobal('fetch', respond({ allow_registration: true, signup_role: 'viewer', demo_account: null })));
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('sign-in', () => {
  it('shows the demo account only when the server offers one', async () => {
    vi.stubGlobal('fetch', respond({ allow_registration: true, signup_role: 'viewer', demo_account: { email: 'demo@x.test', password: 'pw' } }));
    show(<LoginPage />);
    expect(await screen.findByText(/Fill it in/i)).toBeInTheDocument();
  });

  it('hides demo credentials and sign-up when they are off', async () => {
    vi.stubGlobal('fetch', respond({ allow_registration: false, signup_role: 'viewer', demo_account: null }));
    show(<LoginPage />);
    await vi.waitFor(() => expect(screen.queryByText(/Create an account/i)).not.toBeInTheDocument());
    expect(screen.getByRole('heading', { name: /LYNX AI/i })).toBeInTheDocument();
    expect(screen.queryByText(/Fill it in/i)).not.toBeInTheDocument();
  });

  it('renders the registration form', () => {
    show(<RegisterPage />);
    expect(screen.getByRole('button', { name: /Create Account/i })).toBeInTheDocument();
  });

  it('turns validation errors into readable text', async () => {
    vi.stubGlobal('fetch', respond({ detail: [{ msg: 'Value error, Password is too easy to guess.' }] }, 422));
    await expect(apiRequest('/x', { skipAuth: true })).rejects.toThrow('Password is too easy to guess.');
  });
});

describe('results', () => {
  it('shows N/A when there is no score', () => {
    const { rerender } = render(<RiskGauge score={84} />);
    expect(screen.getByText('84')).toBeInTheDocument();
    rerender(<RiskGauge score={null} />);
    expect(screen.getByText('N/A')).toBeInTheDocument();
  });

  const record = (over: Partial<AnalysisRecord> = {}) => ({
    id: 'a1', analysis_type: 'url', input_summary: 'hxxp://bad[.]test/login', target_value: 'http://bad.test/login', risk_score: 99, severity: 'critical',
    classification: 'phishing', confidence_type: 'x', model_name: 'url_detector', model_version: '2', model_status: 'model_backed', is_synthetic: false,
    evidence: [{ feature: 'url_entropy', observation: 'High lexical entropy (4.28 bits/char)', weight: 'high' }, { feature: 'is_suspicious_tld', observation: 'TLD', weight: 'medium' }],
    indicators: [], explanation: '', recommendations: [], signal_breakdown: {}, limitations: [],
    raw_result: {
      attack_story: { type: 'x', title: 'Payment diversion', mitre: 'T1657', explanation: 'Why.', next_step: 'Money moves on.', actions: ['Do not pay.'] },
      related: [], defense: { mode: 'auto', incident_id: 'i1', actions: [{ id: 'a', target_type: 'domain', target_value: 'bad.test', status: 'active' }] },
    },
    ...over,
  }) as AnalysisRecord;
  const showResult = (r: AnalysisRecord) => show(<QueryClientProvider client={new QueryClient()}><CheckResult result={r} /></QueryClientProvider>);

  it('leads with a plain answer, what to do and the response', () => {
    showResult(record());
    expect(screen.getByRole('heading', { name: 'This looks dangerous' })).toBeInTheDocument();
    expect(screen.getByText('Do not pay.')).toBeInTheDocument();
    expect(screen.getByText(/Money moves on/)).toBeInTheDocument();
    expect(screen.getByText(/bad\.test is on your blocked list/)).toBeInTheDocument();
    expect(reasonsFor(record())).toEqual(['The ending of the address is one that scam sites often use.']);
  });

  it('never calls a low score safe, and never hides a check that did not run', () => {
    expect(levelOf({ risk_score: 5 })).toBe('clear');
    expect(VERDICTS.clear.advice).toMatch(/not a guarantee/);
    expect(levelOf({ risk_score: 0, model_status: 'unavailable' })).toBe('unknown');
  });

  it('describes a log file as a log file, not as a message', () => {
    const log = record({
      analysis_type: 'log', input_summary: 'Uploaded file: access.log (900 bytes)', target_value: 'access.log', risk_score: 30,
      evidence: [{ feature: 'log_summary', observation: '2 of 600 requests looked unusual.', weight: 'medium' }], raw_result: { log: { examples: [] } },
    });
    showResult(log);
    expect(screen.getByRole('heading', { name: 'Probably fine, but worth a look' })).toBeInTheDocument();
    expect(screen.getByText('access.log')).toBeInTheDocument();
    expect(screen.getAllByText('2 of 600 requests looked unusual.').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: /I already clicked it/ })).toBeNull();
  });

  it('gives first aid to someone who already clicked', () => {
    showResult(record());
    fireEvent.click(screen.getByRole('button', { name: /I already clicked it/ }));
    fireEvent.click(screen.getByRole('button', { name: /I typed my password/ }));
    expect(screen.getByText(/Change that password now/)).toBeInTheDocument();
  });
});

describe('one box for everything', () => {
  it.each([
    ['paypal.com', 'url'], ['HXXP://bad[.]test/x', 'url'], ['https://a.test/?q=1', 'url'], ['192.0.2.1/login', 'url'],
    ['Please call me now', 'message'], ['someone@bank.test', 'message'], ['See http://bad.test today', 'message'],
  ])('reads %s as a %s', (text, kind) => expect(detect(text)?.kind).toBe(kind));

  it('picks the subject and sender out of a pasted email', () => {
    expect(detect('From: Bank <help@bank.test>\nSubject: Account locked\n\nSign in now.')).toEqual({ kind: 'message', subject: 'Account locked', sender: 'help@bank.test', body: 'Sign in now.' });
  });
});

describe('assistant text', () => {
  it('formats lists and bold but never runs HTML', () => {
    const { container } = render(<RichText text={'### Title\n1. **Stop**\n2. Call\n<img src=x onerror=alert(1)>'} />);
    expect(container.querySelectorAll('ol li')).toHaveLength(2);
    expect(container.querySelector('strong')).toHaveTextContent('Stop');
    expect(container.querySelector('img')).toBeNull();
  });
});

describe('staying signed in', () => {
  const Who = () => { const { user, loading } = useAuth(); return <p>{loading ? 'loading' : user?.full_name ?? 'signed out'}</p>; };
  it('survives one busy reply from the server', async () => {
    setStoredTokens('a', 'r');
    const replies = [new Response('{}', { status: 429 }), new Response(JSON.stringify({ full_name: 'Sam' }), { headers: { 'content-type': 'application/json' } })];
    vi.stubGlobal('fetch', vi.fn(async () => replies.shift()!));
    show(<Who />);
    expect(await screen.findByText('Sam', {}, { timeout: 3000 })).toBeInTheDocument();
    clearStoredTokens();
  });
});
