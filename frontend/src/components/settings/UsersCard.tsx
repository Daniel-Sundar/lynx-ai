import React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Users } from 'lucide-react';
import { Button, Card, ErrorBanner, Select } from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import type { User } from '@/types/api';

/** Admin only: approve new sign-ups by giving them a role, or switch accounts off. */
export function UsersCard() {
  const { user: me } = useAuth();
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ['users'], queryFn: () => apiRequest<User[]>('/api/v1/auth/users') });
  const update = useMutation({
    mutationFn: ({ id, ...changes }: { id: string; role?: string; is_active?: boolean }) =>
      apiRequest(`/api/v1/auth/users/${id}`, { method: 'PATCH', body: JSON.stringify(changes) }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['users'] }),
  });
  const error = users.error || update.error;

  return (
    <Card className="space-y-3">
      <div className="flex items-center gap-2">
        <Users className="h-4 w-4 text-green" />
        <h2 className="text-sm font-semibold text-ink">People and access</h2>
      </div>
      <p className="text-xs text-muted">
        Viewers can scan and see their own results. Analysts see everything and handle incidents and blocks. Admins also manage people.
      </p>
      {error && <ErrorBanner message={(error as Error).message} />}
      <ul className="divide-y divide-line">
        {users.data?.map((u) => (
          <li key={u.id} className="flex flex-col gap-2 py-2.5 text-xs sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0">
              <div className="font-medium text-ink">{u.full_name}{!u.is_active && <span className="ml-2 text-red">Disabled</span>}</div>
              <div className="truncate text-muted">{u.email}</div>
            </div>
            {u.id === me?.id ? (
              <span className="text-muted">You ({u.role})</span>
            ) : (
              <div className="flex gap-2">
                <Select aria-label={`Role for ${u.full_name}`} className="w-28 py-1 text-xs" value={u.role} disabled={update.isPending} onChange={(e) => update.mutate({ id: u.id, role: e.target.value })}>
                  <option value="viewer">Viewer</option>
                  <option value="analyst">Analyst</option>
                  <option value="admin">Admin</option>
                </Select>
                <Button size="sm" variant={u.is_active ? 'danger' : 'secondary'} disabled={update.isPending} onClick={() => update.mutate({ id: u.id, is_active: !u.is_active })}>
                  {u.is_active ? 'Disable' : 'Enable'}
                </Button>
              </div>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}
