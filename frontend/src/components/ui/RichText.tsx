import React from 'react';

const inline = (text: string) =>
  text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) =>
    part.startsWith('**') && part.endsWith('**') && part.length > 4 ? <strong key={i} className="font-semibold text-slate-50">{part.slice(2, -2)}</strong>
      : part.startsWith('`') && part.endsWith('`') && part.length > 2 ? <span key={i} className="font-medium">{part.slice(1, -1)}</span>
        : part);

/** Shows headings, lists and bold from the assistant as formatting. Everything else stays plain text, so no HTML is ever run. */
export function RichText({ text }: { text: string }) {
  const out: React.ReactNode[] = [];
  let list: { ordered: boolean; items: string[] } | null = null;
  const flush = () => {
    if (!list) return;
    const items = list.items.map((t, i) => <li key={i}>{inline(t)}</li>);
    out.push(list.ordered ? <ol key={out.length} className="list-decimal space-y-1.5 pl-5">{items}</ol> : <ul key={out.length} className="list-disc space-y-1.5 pl-5">{items}</ul>);
    list = null;
  };
  for (const line of text.split('\n')) {
    const item = line.match(/^\s*(?:([-*])|\d+[.)])\s+(.*)$/);
    if (item) {
      const ordered = !item[1];
      if (list && list.ordered !== ordered) flush();
      (list ??= { ordered, items: [] }).items.push(item[2]);
      continue;
    }
    if (!line.trim()) continue;
    flush();
    const heading = line.match(/^#{1,6}\s+(.*)$/);
    out.push(heading ? <p key={out.length} className="pt-1 text-base font-semibold text-slate-50">{inline(heading[1])}</p> : <p key={out.length}>{inline(line)}</p>);
  }
  flush();
  return <div className="space-y-2.5">{out}</div>;
}
