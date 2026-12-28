import { Link, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Plus } from 'lucide-react';
import { CheckResult } from '@/components/check/CheckResult';
import { Skeleton } from '@/components/ui/primitives';
import { apiRequest } from '@/services/api';
import type { AnalysisRecord } from '@/types/api';

export function CheckPage() {
  const { id } = useParams();
  const { data, error } = useQuery({
    queryKey: ['check', id],
    queryFn: () => apiRequest<AnalysisRecord>(`/api/v1/ai/analyses/${id}`),
  });
  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex items-center justify-between gap-3">
        <h1 className="text-lg font-semibold text-ink">Your result</h1>
        <Link to="/" className="inline-flex min-h-[44px] items-center gap-2 rounded-lg border border-green bg-green px-4 text-sm font-semibold text-white hover:border-ink">
          <Plus className="h-4 w-4" aria-hidden /> Check something else
        </Link>
      </div>
      {error ? (
        <p className="rounded-xl border border-line p-6 text-sm text-muted">We could not find this result. It may belong to someone else, or it was removed.</p>
      ) : data ? <CheckResult key={data.id} result={data} /> : <Skeleton className="h-72 w-full" />}
    </div>
  );
}
