import Link from "next/link";
import { ArrowLeft, ShieldCheck } from "lucide-react";

export default function NotFoundPage() {
  return (
    <main className="grid min-h-screen place-items-center bg-background px-4 py-10">
      <section className="w-full max-w-lg border border-border bg-surface">
        <div className="flex items-center gap-3 border-b border-border px-5 py-4">
          <ShieldCheck className="text-secondary" size={20} aria-hidden="true" />
          <p className="font-mono text-[10px] uppercase tracking-[0.12em] text-on-surface-subtle">
            Sophos Web Manager · console NOC
          </p>
        </div>
        <div className="px-5 py-8">
          <p className="font-mono text-xs text-error">ERRO 404</p>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight">Página não encontrada</h1>
          <p className="mt-2 text-sm text-on-surface-muted">
            O endereço não corresponde a uma tela disponível no console.
          </p>
          <Link
            href="/"
            className="mt-5 inline-flex min-h-9 items-center gap-2 border border-border-strong bg-surface-elevated px-3 py-2 text-sm font-semibold hover:border-secondary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            <ArrowLeft size={14} aria-hidden="true" /> Voltar à visão geral
          </Link>
        </div>
      </section>
    </main>
  );
}
