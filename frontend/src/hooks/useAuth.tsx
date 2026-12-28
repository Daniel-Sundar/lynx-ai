import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { ApiError, apiRequest, clearStoredTokens, getStoredTokens, setStoredTokens } from '@/services/api';
import type { TokenResponse, User } from '@/types/api';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: { email: string; full_name: string; password: string; department?: string }) => Promise<void>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    const { access } = getStoredTokens();
    if (!access) {
      setUser(null);
      setLoading(false);
      return;
    }
    for (let attempt = 1; ; attempt += 1) {
      try {
        setUser(await apiRequest<User>('/api/v1/auth/me'));
        break;
      } catch (e) {
        const refused = e instanceof ApiError && (e.status === 401 || e.status === 403);
        if (refused) clearStoredTokens();
        if (refused || attempt === 3) {
          setUser(null);
          break;
        }
        await new Promise((r) => setTimeout(r, attempt * 1000)); // busy or offline for a moment: try again
      }
    }
    setLoading(false);
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  const login = useCallback(async (email: string, password: string) => {
    const data = await apiRequest<TokenResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
      skipAuth: true,
    });
    setStoredTokens(data.access_token, data.refresh_token);
    setUser(data.user);
  }, []);

  const register = useCallback(
    async (payload: { email: string; full_name: string; password: string; department?: string }) => {
      const data = await apiRequest<TokenResponse>('/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify(payload),
        skipAuth: true,
      });
      setStoredTokens(data.access_token, data.refresh_token);
      setUser(data.user);
    },
    [],
  );

  const logout = useCallback(async () => {
    const { refresh } = getStoredTokens();
    try {
      await apiRequest('/api/v1/auth/logout', {
        method: 'POST',
        body: JSON.stringify({ refresh_token: refresh }),
      });
    } catch {
      // Clear local session regardless
    }
    clearStoredTokens();
    setUser(null);
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, login, register, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
