import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { motion } from 'framer-motion';
import { Lock, Mail, Shield } from 'lucide-react';
import { LynxLogo } from '@/components/ui/LynxLogo';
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
    <div className="flex min-h-screen items-center justify-center bg-[#080B14] bg-lynx-grid bg-[size:32px_32px] p-4">
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -left-24 -top-24 h-96 w-96 rounded-full bg-cyan-500/10 blur-[120px]" />
        <div className="absolute -bottom-24 -right-24 h-96 w-96 rounded-full bg-violet-500/10 blur-[120px]" />
      </div>

      <motion.div
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        className="relative z-10 w-full max-w-md rounded-2xl border border-slate-800/90 bg-[#0D1220]/90 p-8 shadow-2xl backdrop-blur-xl"
      >
        <div className="mb-6 flex flex-col items-center text-center">
          <LynxLogo size={46} showWordmark={false} />
          <h1 className="mt-4 text-2xl font-extrabold tracking-tight text-slate-50">
            LYNX <span className="text-cyan-400">AI</span>
          </h1>
          <p className="mt-1 text-xs uppercase tracking-[0.18em] text-slate-400">
            Detect. Understand. Predict. Defend.
          </p>
        </div>

        {error && (
          <div className="mb-4">
            <ErrorBanner message={error} />
          </div>
        )}

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="mb-1.5 block text-xs font-medium text-slate-300">Email</label>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <Input id="login-email" type="email" placeholder="you@example.org" className="pl-9" {...register('email')} />
            </div>
            {errors.email && <p className="mt-1 text-xs text-red-400">{errors.email.message}</p>}
          </div>

          <div>
            <label htmlFor="login-password" className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
              <Input id="login-password" type="password" placeholder="••••••••••••" className="pl-9" {...register('password')} />
            </div>
            {errors.password && <p className="mt-1 text-xs text-red-400">{errors.password.message}</p>}
          </div>

          <Button type="submit" className="w-full" size="lg" loading={isSubmitting}>
            <Shield className="h-4 w-4" /> Sign in
          </Button>
        </form>

        {demo && (
        <div className="mt-5 rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-3 text-xs text-slate-300">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-cyan-300">Try the demo account</span>
            <button
              type="button"
              onClick={fillDemo}
              className="rounded border border-cyan-500/35 px-2 py-0.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/15"
            >
              Fill it in
            </button>
          </div>
          <p className="mt-1 font-mono text-xs text-slate-400">
            {demo.email} / {demo.password}
          </p>
        </div>
        )}

        {config?.allow_registration !== false && (
        <p className="mt-6 text-center text-xs text-slate-400">
          New to LYNX AI?{' '}
          <Link to="/register" className="font-medium text-cyan-400 hover:underline">
            Create an account
          </Link>
        </p>
        )}
      </motion.div>
    </div>
  );
}
