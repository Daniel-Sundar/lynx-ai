import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { motion } from 'framer-motion';
import { UserPlus } from 'lucide-react';
import { LynxLogo } from '@/components/ui/LynxLogo';
import { Button, ErrorBanner, Input } from '@/components/ui/primitives';
import { useAuth } from '@/hooks/useAuth';

const registerSchema = z.object({
  full_name: z.string().min(2, 'Enter your full name'),
  email: z.string().email('Enter a valid email address'),
  department: z.string().min(2).max(100),
  password: z.string().min(8, 'Password must be at least 8 characters'),
});

type RegisterForm = z.infer<typeof registerSchema>;

export function RegisterPage() {
  const { register: registerUser } = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<RegisterForm>({
    resolver: zodResolver(registerSchema),
    defaultValues: { department: 'Security Operations' },
  });

  const onSubmit = async (values: RegisterForm) => {
    setError(null);
    try {
      await registerUser(values);
      navigate('/');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Unable to create account.');
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#080B14] bg-lynx-grid bg-[size:32px_32px] p-4">
      <motion.div
        initial={{ opacity: 0, y: 14 }}
        animate={{ opacity: 1, y: 0 }}
        className="w-full max-w-md rounded-2xl border border-slate-800/90 bg-[#0D1220]/90 p-8 shadow-2xl backdrop-blur-xl"
      >
        <div className="mb-6 flex flex-col items-center text-center">
          <LynxLogo size={42} showWordmark={false} />
          <h1 className="mt-3 text-xl font-bold text-slate-50">Create LYNX AI Account</h1>
          <p className="mt-1 text-xs text-slate-400">
            Provision an analyst workspace protected with Argon2id & JWT
          </p>
        </div>

        {error && (
          <div className="mb-4">
            <ErrorBanner message={error} />
          </div>
        )}

        <form onSubmit={handleSubmit(onSubmit)} className="space-y-3.5">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Full Name</label>
            <Input placeholder="Jordan Rivera" {...register('full_name')} />
            {errors.full_name && <p className="mt-1 text-xs text-red-400">{errors.full_name.message}</p>}
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Email Address</label>
            <Input type="email" placeholder="jordan@org.example" {...register('email')} />
            {errors.email && <p className="mt-1 text-xs text-red-400">{errors.email.message}</p>}
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Department</label>
            <Input placeholder="Security Operations" {...register('department')} />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
            <Input type="password" placeholder="Min. 8 characters" {...register('password')} />
            {errors.password && <p className="mt-1 text-xs text-red-400">{errors.password.message}</p>}
          </div>

          <Button type="submit" className="w-full" size="lg" loading={isSubmitting}>
            <UserPlus className="h-4 w-4" /> Register Analyst Account
          </Button>
        </form>

        <p className="mt-5 text-center text-xs text-slate-400">
          Already registered?{' '}
          <Link to="/login" className="font-medium text-cyan-400 hover:underline">
            Sign in
          </Link>
        </p>
      </motion.div>
    </div>
  );
}
