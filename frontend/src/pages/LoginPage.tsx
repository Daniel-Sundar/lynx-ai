import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Lock, Mail, Shield } from 'lucide-react';
import { AuthFrame } from '@/components/layout/AuthFrame';
import { Button, ErrorBanner, Input } from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';
import { apiRequest } from '@/services/api';
import type { AuthConfig } from '@/types/api';

const loginSchema = z.object({
  email: z.string().email('Enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
});

type LoginForm = z.infer<typeof loginSchema>;

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const demo = config?.demo_account;

  useEffect(() => {
    apiRequest<AuthConfig>('/api/v1/auth/config', { skipAuth: true })
      .then(setConfig)
      .catch(() => setConfig(null));
  }, []);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors, isSubmitting },
  } = useForm<LoginForm>({ resolver: zodResolver(loginSchema) });

  const onSubmit = async (values: LoginForm) => {
    setError(null);
    try {
      await login(values.email, values.password);
      navigate('/');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to sign in.');
    }
  };

  const fillDemo = () => {
    if (!demo) return;
    setValue('email', demo.email);
    setValue('password', demo.password);
  };

  return (
    <AuthFrame>
        <div className="mb-6">
          <h1 className="text-2xl font-bold tracking-tight text-ink">Sign in</h1>
        </div>

        {error && (
          <div className="mb-4">
            <ErrorBanner message={error} />
          </div>
        )}

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="mb-1.5 block text-xs font-medium text-muted">Email</label>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
              <Input id="login-email" type="email" placeholder="you@example.org" className="pl-9" {...register('email')} />
            </div>
            {errors.email && <p className="mt-1 text-xs text-red">{errors.email.message}</p>}
          </div>

          <div>
            <label htmlFor="login-password" className="mb-1.5 block text-xs font-medium text-muted">Password</label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" />
              <Input id="login-password" type="password" placeholder="••••••••••••" className="pl-9" {...register('password')} />
            </div>
            {errors.password && <p className="mt-1 text-xs text-red">{errors.password.message}</p>}
          </div>

          <Button type="submit" className="w-full" size="lg" loading={isSubmitting}>
            <Shield className="h-4 w-4" /> Sign in
          </Button>
        </form>

        {demo && (
        <div className="mt-5 rounded-lg border border-green bg-white p-3 text-xs text-muted">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-green">Try the demo account</span>
            <button
              type="button"
              onClick={fillDemo}
              className="rounded border border-green px-2 py-0.5 text-xs font-medium text-green hover:bg-mist"
            >
              Fill it in
            </button>
          </div>
          <p className="mt-1 font-mono text-xs text-muted">
            {demo.email} / {demo.password}
          </p>
        </div>
        )}

        {config?.allow_registration !== false && (
        <p className="mt-6 text-center text-xs text-muted">
          New to LYNX AI?{' '}
          <Link to="/register" className="font-medium text-green hover:underline">
            Create an account
          </Link>
        </p>
        )}
    </AuthFrame>
  );
}
