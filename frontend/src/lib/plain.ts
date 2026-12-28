import type { AnalysisRecord, AttackStory } from '@/types/api';

/** Turns scan data into the words people see. Technical values stay under "Technical details". */

export type Level = 'danger' | 'suspicious' | 'careful' | 'clear' | 'unknown';

export const VERDICTS: Record<Level, { short: string; title: string; advice: string }> = {
  danger: { short: 'Dangerous', title: 'This looks dangerous', advice: 'Do not open it, reply or enter any details.' },
  suspicious: { short: 'Suspicious', title: 'This looks suspicious', advice: 'Do not act on it until you have checked it another way.' },
  careful: { short: 'Be careful', title: 'Be careful with this', advice: 'We could not confirm it is safe. Check who sent it first.' },
  clear: { short: 'No warning signs', title: 'No warning signs found', advice: 'This is a good sign, but not a guarantee.' },
  unknown: { short: 'Not checked', title: 'We could not check this', advice: 'Treat it as unsafe for now and try again later.' },
};

// A log is judged as a whole, so the advice for links and messages does not fit it.
const LOG_VERDICTS: Partial<typeof VERDICTS> = {
  danger: { short: 'Dangerous', title: 'Signs of an attack', advice: 'Act on this now, or pass it to whoever looks after your network.' },
  suspicious: { short: 'Suspicious', title: 'Something looks wrong', advice: 'Have someone look at this soon.' },
  careful: { short: 'Be careful', title: 'Probably fine, but worth a look', advice: 'A few entries looked unusual.' },
  clear: { short: 'No warning signs', title: 'No attacks found', advice: 'This is a good sign, but not a guarantee.' },
};

export function verdictOf(r: { analysis_type: string; risk_score: number | null; model_status?: string }) {
  const level = levelOf(r);
  return (r.analysis_type === 'log' && LOG_VERDICTS[level]) || VERDICTS[level];
}

export function levelOf(r: { risk_score: number | null; model_status?: string }): Level {
  if (r.risk_score === null || r.model_status === 'unavailable') return 'unknown';
  if (r.risk_score >= 75) return 'danger';
  if (r.risk_score >= 50) return 'suspicious';
  return r.risk_score >= 25 ? 'careful' : 'clear';
}

export const KIND_LABELS: Record<string, string> = {
  url: 'Link', email: 'Message', file: 'File', log: 'Log file', behavior: 'Account activity', combined: 'Link and message',
};

/** A name people recognise: the link, the subject, or the file name. */
export function titleOf(r: Pick<AnalysisRecord, 'analysis_type' | 'input_summary' | 'target_value'>): string {
  const summary = r.input_summary.replace(/^\[SYNTHETIC DEMO\]\s*/i, '');
  if (r.analysis_type === 'combined') return r.target_value || 'Link and message';
  if (r.analysis_type === 'file' || r.analysis_type === 'log') return summary.replace(/^Uploaded file:\s*/, '').replace(/\s*\(\d+ bytes\)$/, '');
  if (r.analysis_type === 'url') return summary.replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.').replace(/^https?:\/\//, '');
  return summary.replace(/^Subject:\s*/, '');
}

const REASONS: Record<string, string> = {
  is_suspicious_tld: 'The ending of the address is one that scam sites often use.',
  has_ip_literal: 'The link goes to a bare number instead of a named website.',
  raw_ip_address: 'The link goes to a bare number instead of a named website.',
  has_punycode: 'The address uses special letters that can imitate a real name.',
  has_at_symbol: 'The address is written to hide where it really goes.',
  userinfo_trick: 'The address is written to hide where it really goes.',
  subdomain_count: 'The address has many parts, which can hide the real website.',
  suspicious_keyword_count: 'The address uses words like “login”, “verify” or “secure” to look official.',
  brand_impersonation_pattern: 'A company name appears in the link, but the site is not theirs.',
  has_executable_ext: 'The link downloads a program or archive file.',
  has_double_slash_redirect: 'The link may send you on to another site.',
  is_shortener: 'It is a shortened link, so you cannot see where it goes.',
  url_shortener: 'It is a shortened link, so you cannot see where it goes.',
  shared_hosting: 'Anyone can put a page on this website, so its name proves nothing.',
  urgency_pressure_tactics: 'It rushes you to act quickly.',
  credential_theft_indicators: 'It asks about passwords, codes or account details.',
  impersonation_indicators: 'It speaks as an official body, or does not use your name.',
  social_engineering_patterns: 'It uses wording that scammers often use to win trust.',
  suspicious_embedded_links: 'It contains a link that looks unsafe.',
  known_domain: 'It belongs to a well-known website.',
  on_blocklist: 'Your team has already blocked this site.',
  failed_login_count: 'There were far more failed sign-ins than normal.',
  bytes_transferred_mb: 'Much more data was moved than normal.',
  unique_resources_accessed: 'Many more files or systems were opened than normal.',
  access_frequency_per_hour: 'The account was used much faster than normal.',
  session_duration_minutes: 'The session length was unusual.',
};

// Scored, but true of many ordinary links too, so they are not given as a reason.
const TECHNICAL_ONLY = new Set(['is_https', 'url_entropy', 'url_length', 'lexical_baseline', 'linguistic_baseline', 'baseline_alignment', 'has_non_standard_port', 'hour_of_day']);
const ORDER: Record<string, number> = { high: 0, medium: 1, low: 2 };

/** Up to three reasons in plain words, strongest first. */
export function reasonsFor(r: AnalysisRecord): string[] {
  const level = levelOf(r);
  const risky = level === 'danger' || level === 'suspicious' || level === 'careful';
  const seen = new Set<string>();
  if (r.analysis_type === 'log') return r.evidence.map((e) => e.observation).slice(0, 4);
  for (const e of [...(r.evidence ?? [])].sort((a, b) => (ORDER[a.weight] ?? 3) - (ORDER[b.weight] ?? 3))) {
    if (TECHNICAL_ONLY.has(e.feature)) continue;
    if (risky && e.weight === 'low' && e.feature !== 'shared_hosting') continue;
    if (e.feature === 'known_domain' && risky) continue;
    const quote = e.observation.match(/matched "(.+)"\.?$/)?.[1];
    if (e.feature.endsWith('_not_checked')) seen.add('Part of this could not be checked.');
    else if (quote) seen.add(`It says “${quote}”, which is typical of this kind of scam.`);
    else if (e.feature === 'link_in_message') seen.add(`It contains an unsafe-looking link: ${e.observation.split(' scored ')[0].replace(/^hxxps?:\/\//i, '').replace(/\[\.\]/g, '.')}`);
    else if (REASONS[e.feature]) seen.add(REASONS[e.feature]);
    else if (/^(brand_|lure_|generated_|sender_anomaly|possible_open_redirect)/.test(e.feature)) seen.add(e.observation);
  }
  if (seen.size === 0) {
    if (level === 'clear') return ['Nothing in it matches the scams LYNX AI knows about.'];
    if (level === 'unknown') return ['The checker was not available.'];
    if (r.analysis_type === 'url') return ['The address looks like ones used by fake websites.'];
    if (r.analysis_type === 'behavior') return ['This does not match how the account is normally used.'];
    return ['The wording is similar to known scam messages.'];
  }
  return [...seen].slice(0, 3);
}

/** Up to three things to do now. */
export function stepsFor(r: AnalysisRecord): string[] {
  const level = levelOf(r);
  const story = r.raw_result?.attack_story as (AttackStory & { actions?: string[] }) | null | undefined;
  if ((level === 'danger' || level === 'suspicious') && story?.actions?.length) return story.actions.slice(0, 3);
  if (r.analysis_type === 'log') return level === 'clear' ? ['Nothing to do now.', 'Check a new log from time to time.'] : ['Open Technical details to see which rows stood out.', 'Ask whoever runs the system whether they can explain them.', 'Check a newer log to see if it happens again.'];
  if (level === 'danger' || level === 'suspicious') return ['Do not open links or attachments.', 'Do not reply or share any details.', 'Check with the sender on a number you already have.'];
  if (level === 'clear') return ['If you were expecting it, you can carry on.', 'If not, check with the sender another way before you sign in or pay.'];
  return ['Do not sign in or pay from this link or message.', 'Type the website address you already know instead.', 'Ask the sender in person or by phone.'];
}

export type Detected = { kind: 'url'; url: string } | { kind: 'message'; subject: string; sender: string; body: string };

/** Works out whether someone pasted a link or a message, so they do not have to choose. */
export function detect(raw: string): Detected | null {
  const text = raw.trim();
  if (text.length < 4) return null;
  if (!/\s/.test(text) && !/^[^/@]+@[^/@]+$/.test(text)) {
    const url = text.replace(/^<|>$/g, '').replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)/g, '.');
    if (/^https?:\/\//i.test(url) || /^[\w-]+(\.[\w-]+)+([:/?#]|$)/.test(url)) return { kind: 'url', url };
  }
  const header = (name: string) => text.match(new RegExp(`^${name}:[ \\t]*(.+)$`, 'im'))?.[1].trim() ?? '';
  const from = header('From');
  return {
    kind: 'message',
    subject: header('Subject').slice(0, 500),
    sender: (from.match(/[\w.+-]+@[\w.-]+\.\w+/)?.[0] ?? '').slice(0, 255),
    body: text.replace(/^(From|To|Subject|Date|Sent|Cc):.*\r?\n?/gim, '').trim() || text,
  };
}

export const CASE_STATUS: Record<string, string> = {
  New: 'New', Investigating: 'In progress', Contained: 'Under control', Resolved: 'Solved', 'False Positive': 'False alarm',
};
