import { useState } from 'react';
import { CreditCard, Download, KeyRound, MousePointerClick } from 'lucide-react';
import { cn } from '@/lib/utils';

const CASES = [
  { key: 'opened', label: 'I only opened it', icon: MousePointerClick, steps: ['Close the page. Do not type anything or allow any pop-ups.', 'Delete anything it downloaded without opening it.', 'Update your browser and phone or computer.'] },
  { key: 'password', label: 'I typed my password', icon: KeyRound, steps: ['Change that password now, on the real website.', 'Change it everywhere else you use the same one.', 'Choose “sign out of all devices” and turn on two-step sign-in.', 'Tell your administrator if it was a work or school account.'] },
  { key: 'money', label: 'I shared bank details or a code', icon: CreditCard, steps: ['Call your bank now, using the number on your card.', 'Ask them to block the card and stop any payment.', 'Keep the message and report the fraud to the police or your national cybercrime service.'] },
  { key: 'installed', label: 'I installed something', icon: Download, steps: ['Disconnect that device from the internet.', 'Do not use it for banking or passwords.', 'Change important passwords from a different device.', 'Ask your administrator or a technician to clean it.'] },
] as const;

/** First aid for someone who has already acted on a scam. */
export function ClickedHelp() {
  const [picked, setPicked] = useState<string | null>(null);
  const current = CASES.find((c) => c.key === picked);
  return (
    <section className="rounded-xl border border-line bg-white p-5" aria-label="Help if you already clicked">
      <h3 className="text-base font-semibold text-ink">What happened?</h3>
      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        {CASES.map(({ key, label, icon: Icon }) => (
          <button
            key={key}
            type="button"
            aria-pressed={picked === key}
            onClick={() => setPicked(key)}
            className={cn(
              'flex min-h-[48px] items-center gap-3 rounded-lg border px-4 py-2.5 text-left text-sm font-medium transition',
              picked === key ? 'border-green bg-green text-white' : 'border-line bg-white text-ink hover:border-line',
            )}
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden /> {label}
          </button>
        ))}
      </div>
      {current && (
        <ol className="mt-4 list-decimal space-y-2 pl-5 text-sm leading-relaxed text-ink" aria-live="polite">
          {current.steps.map((s) => <li key={s}>{s}</li>)}
        </ol>
      )}
    </section>
  );
}
