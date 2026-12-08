import Link from "next/link";
import { ShieldAlert, Terminal } from "lucide-react";

export default function HomePage() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-background p-6">
      <section className="w-full max-w-xl rounded-lg border border-border bg-surface p-6">
        <div className="flex items-center justify-between border-b border-border pb-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-border-strong bg-surface-sunken text-secondary">
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-on-surface">
                Sophos Web Manager
              </h1>
              <p className="font-mono text-xs text-on-surface-muted">
                SFOS 19.x – 22.x · XML API PORT 7777
              </p>
            </div>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-surface-sunken px-2 py-1 font-mono text-xs text-success">
            <span className="h-1.5 w-1.5 rounded-full bg-success" />
            NOC READY
          </span>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-on-surface-muted">
          Base estrutural do console operacional inicializada. Conecte o painel
          autenticado para gerenciar inventário de firewalls, sondagem de
          versões, simulações em Dry-Run e reversão por snapshot XML.
        </p>

        <div className="mt-6 flex flex-wrap items-center gap-3">
          <Link
            href="/login"
            className="inline-flex h-9 items-center gap-2 rounded-md bg-primary px-4 text-xs font-semibold tracking-wide text-on-primary transition-colors hover:bg-primary-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            <Terminal className="h-4 w-4" aria-hidden="true" />
            Acessar Console
          </Link>
          <span className="font-mono text-xs text-on-surface-subtle">
            API: {process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"}
          </span>
        </div>
      </section>
    </main>
  );
}
