import { cn } from '@/lib/utils';

interface LynxLogoProps {
  size?: number;
  showWordmark?: boolean;
  className?: string;
}

export function LynxLogo({ size = 36, showWordmark = true, className }: LynxLogoProps) {
  return (
    <div className={cn('inline-flex select-none items-center gap-2.5', className)}>
      <svg width={size} height={size} viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="LYNX AI emblem" className="shrink-0">
        <rect width="64" height="64" rx="14" className="fill-red" />
        <path d="M16 14L23.5 24.5L32 20L40.5 24.5L48 14L50.5 32.5L32 51.5L13.5 32.5L16 14Z" className="fill-white" />
        <path d="M21 31L28.5 34.2L22.8 36.2L21 31Z" className="fill-green" />
        <path d="M43 31L35.5 34.2L41.2 36.2L43 31Z" className="fill-green" />
        <path d="M32 39L35.2 43.2H28.8L32 39Z" className="fill-green" />
      </svg>
      {showWordmark && (
        <div className="leading-tight">
          <p className="text-base font-extrabold tracking-wide text-ink">LYNX AI</p>
          <p className="text-xs font-medium text-ink">Cyber defense</p>
        </div>
      )}
    </div>
  );
}
