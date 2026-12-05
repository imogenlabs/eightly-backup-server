import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { authApi } from '../services/api';

type AuthStatus = 'loading' | 'unconfigured' | 'unauthenticated' | 'authenticated' | 'disabled';

interface AuthUser {
  id: string;
  username: string;
  role: string;
  email?: string;
  must_change_password?: boolean;
}

interface AuthContextValue {
  status: AuthStatus;
  user: AuthUser | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  setup: (username: string, password: string, email?: string) => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<AuthUser | null>(null);

  const refresh = async () => {
    try {
      const server = await authApi.status();
      if (server.configured === false) {
        setStatus('unconfigured');
        setUser(null);
        return;
      }
      const me = await authApi.me();
      if (me.data) {
        setUser(me.data);
        setStatus(me.data.id === 'bypass' ? 'disabled' : 'authenticated');
      } else {
        setUser(null);
        setStatus('unauthenticated');
      }
    } catch {
      setUser(null);
      setStatus('unauthenticated');
    }
  };

  useEffect(() => { refresh(); }, []);

  const login = async (username: string, password: string) => {
    const res = await authApi.login(username, password);
    setUser(res.data);
    setStatus('authenticated');
  };

  const logout = async () => {
    await authApi.logout();
    setUser(null);
    setStatus('unauthenticated');
  };

  const setup = async (username: string, password: string, email?: string) => {
    const res = await authApi.setup(username, password, email);
    setUser(res.data);
    setStatus('authenticated');
  };

  return (
    <AuthContext.Provider value={{ status, user, login, logout, setup, refresh }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
