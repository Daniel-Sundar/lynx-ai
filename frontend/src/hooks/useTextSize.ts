import { useState } from 'react';

export const TEXT_SIZES = [{ key: '100', label: 'Normal' }, { key: '112.5', label: 'Large' }, { key: '125', label: 'Extra large' }] as const;
const KEY = 'lynx.textSize';

/** Applies the saved text size. Everything sized in rem follows it. Called once before the app renders. */
export function applyTextSize(size = localStorage.getItem(KEY)): string {
  const valid = TEXT_SIZES.some((s) => s.key === size) ? (size as string) : '100';
  document.documentElement.style.fontSize = valid === '100' ? '' : `${valid}%`;
  return valid;
}

export function useTextSize() {
  const [size, set] = useState(() => applyTextSize());
  return { size, setSize: (next: string) => { localStorage.setItem(KEY, next); set(applyTextSize(next)); } };
}
