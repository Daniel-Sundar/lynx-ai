import { useId } from 'react';
import { cn } from '@/lib/utils';

interface LynxLogoProps {
  size?: number;
  showWordmark?: boolean;
  className?: string;
}

export function LynxLogo({ size = 36, showWordmark = true, className }: LynxLogoProps) {
  const grad = `lynx${useId().replace(/:/g, '')}`; // unique, so a second logo keeps its colours when the first is hidden
  return (
    <div className={cn('inline-flex items-center gap-2.5 select-none', className)}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="LYNX AI emblem"
        className="shrink-0"
      >
        <defs>
          <linearGradient id={grad} x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#22D3EE" />
            <stop offset="100%" stopColor="#8B5CF6" />
          </linearGradient>
        </defs>
        <rect width="64" height="64" rx="14" fill="#0D1220" />
        <rect
          x="2"
          y="2"
          width="60"
          height="60"
          rx="12"
          stroke={`url(#${grad})`}
          strokeWidth="2"
          strokeOpacity="0.6"
        />
        <path
          d="M16 14L23.5 24.5L32 20L40.5 24.5L48 14L50.5 32.5L32 51.5L13.5 32.5L16 14Z"
          stroke={`url(#${grad})`}
          strokeWidth="2.8"
          strokeLinejoin="round"
          fill="#111827"
        />
        <path d="M21 31L28.5 34.2L22.8 36.2L21 31Z" fill="#22D3EE" />
        <path d="M43 31L35.5 34.2L41.2 36.2L43 31Z" fill="#22D3EE" />
        <path d="M32 39L35.2 43.2H28.8L32 39Z" fill="#8B5CF6" />
      </svg>
      {showWordmark && (
        <div className="leading-tight">
          <div className="flex items-center gap-1.5">
            <span className="text-base font-extrabold tracking-wide text-slate-50">LYNX</span>
            <span className="text-base font-semibold tracking-wider text-cyan-400">AI</span>
          </div>
          <p className="text-xs font-medium uppercase tracking-[0.14em] text-slate-400">
            Cyber Defense
          </p>
        </div>
      )}
    </div>
  );
}
