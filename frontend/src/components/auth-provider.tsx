"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { ApiError, authApi } from "@/lib/api";
import type { Operator } from "@/types/api";

interface AuthContextValue {
  operator: Operator | null;
  loading: boolean;
  connectionError: string | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [operator, setOperator] = useState<Operator | null>(null);
  const [loading, setLoading] = useState(true);
  const [connectionError, setConnectionError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    try {
      const current = await authApi.me();
      setOperator(current);
      setConnectionError(null);
    } catch (error) {
      setOperator(null);
      if (error instanceof ApiError && error.status === 401) {
        setConnectionError(null);
      } else {
        setConnectionError("Não foi possível conectar à API local.");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const handleExpiredSession = () => {
      setOperator(null);
      setConnectionError(null);
    };
    window.addEventListener("sophos:auth-expired", handleExpiredSession);
    return () => window.removeEventListener("sophos:auth-expired", handleExpiredSession);
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const response = await authApi.login({ username, password });
    setOperator(response.operator);
    setConnectionError(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      await authApi.logout();
    } finally {
      setOperator(null);
    }
  }, []);

  const value = useMemo(
    () => ({ operator, loading, connectionError, login, logout, refresh }),
    [operator, loading, connectionError, login, logout, refresh]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth deve ser usado dentro de AuthProvider.");
  }
  return context;
}

export function canOperate(role: string | undefined) {
  return role === "admin" || role === "operator";
}
