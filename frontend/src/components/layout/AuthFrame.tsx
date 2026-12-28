import type { ReactNode } from 'react';
import { LynxLogo } from '@/components/ui/LynxLogo';

/** The page around the sign-in and sign-up forms. */
export function AuthFrame({ children }: { children: ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col bg-white">
      <div className="flex h-[72px] shrink-0 items-center bg-white px-5 sm:px-8"><LynxLogo size={40} /></div>
      <div className="flex flex-1 flex-col lg:flex-row">
        <div className="bg-red px-5 py-8 text-white sm:px-8 lg:flex lg:w-[17%] lg:min-w-[240px] lg:flex-col lg:justify-end lg:py-12">
          <p className="text-2xl font-bold leading-snug lg:text-3xl">Detect.<br className="hidden lg:block" /> Understand.<br className="hidden lg:block" /> Predict.<br className="hidden lg:block" /> Defend.</p>
        </div>
        <main className="flex flex-1 items-center justify-center p-5 sm:p-8"><div className="w-full max-w-md">{children}</div></main>
        <div className="h-4 bg-green lg:h-auto lg:w-[17%]" />
      </div>
    </div>
  );
}
