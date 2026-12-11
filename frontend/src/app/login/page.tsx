"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { KeyRound, ShieldCheck } from "lucide-react";
import { useAuth } from "@/components/auth-provider";
import { Button, Field, InlineMessage, TextInput } from "@/components/ui";
import { ApiError } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const { operator, loading, connectionError, login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!loading && operator) router.replace("/");
  }, [loading, operator, router]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      router.replace("/");
    } catch (cause) {
      setError(
        cause instanceof ApiError
          ? cause.detail
          : "Não foi possível acessar a API. Confira se o backend está ativo."
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="grid min-h-screen place-items-center bg-background px-4 py-10">
      <div className="w-full max-w-[420px]">
        <div className="mb-5 flex items-center gap-3 border-b border-border pb-4">
          <div className="grid h-11 w-11 place-items-center border border-secondary/50 bg-secondary/10 text-secondary">
            <ShieldCheck size={22} aria-hidden="true" />
          </div>
          <div>
            <p className="text-lg font-semibold tracking-tight">Sophos Web Manager</p>
            <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-on-surface-subtle">
              Console NOC · acesso local
            </p>
          </div>
        </div>

        <section className="border border-border bg-surface">
          <div className="border-b border-border px-5 py-4">
            <p className="font-mono text-[10px] uppercase tracking-[0.14em] text-secondary">
              Autenticação do operador
            </p>
            <h1 className="mt-1 text-xl font-semibold tracking-tight">Entrar no console</h1>
            <p className="mt-1 text-sm text-on-surface-muted">
              Use a conta de operador configurada no backend local.
            </p>
          </div>
          <form className="space-y-4 p-5" onSubmit={handleSubmit}>
            {connectionError ? <InlineMessage tone="warning">{connectionError}</InlineMessage> : null}
            {error ? <InlineMessage tone="error">{error}</InlineMessage> : null}
            <Field label="Usuário">
              <TextInput
                autoComplete="username"
                autoFocus
                required
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                placeholder="nome do operador"
              />
            </Field>
            <Field label="Senha">
              <TextInput
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Senha do operador"
              />
            </Field>
            <Button type="submit" variant="primary" className="w-full" disabled={submitting}>
              <KeyRound size={15} aria-hidden="true" />
              {submitting ? "Validando credenciais..." : "Acessar console"}
            </Button>
          </form>
          <div className="border-t border-border bg-surface-sunken px-5 py-3">
            <p className="font-mono text-[10px] leading-relaxed text-on-surface-subtle">
              A sessão usa cookie HttpOnly. O token não é salvo no armazenamento do navegador.
            </p>
          </div>
        </section>
        <p className="mt-3 text-center font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
          SFOS 19.x–22.x · XML API · porta 7777
        </p>
      </div>
    </main>
  );
}
