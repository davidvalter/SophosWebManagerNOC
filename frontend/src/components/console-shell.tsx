"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  ArrowLeftRight,
  ClipboardList,
  Gauge,
  Layers3,
  LogOut,
  Network,
  ScrollText,
  ShieldCheck,
  UsersRound,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "@/components/auth-provider";
import { Button, InlineMessage, LoadingState } from "@/components/ui";

const navigation = [
  { href: "/", label: "Visão geral", icon: Gauge, section: "FROTA" },
  { href: "/firewalls", label: "Firewalls", icon: ShieldCheck, section: "FROTA" },
  { href: "/modules/access-profiles", label: "Perfis de acesso", icon: ShieldCheck, section: "MÓDULOS" },
  { href: "/modules/users", label: "Usuários", icon: UsersRound, section: "MÓDULOS" },
  { href: "/modules/hosts", label: "Hosts", icon: Network, section: "MÓDULOS" },
  { href: "/modules/firewall-rules", label: "Regras de firewall", icon: Layers3, section: "MÓDULOS" },
  { href: "/jobs", label: "Jobs", icon: Activity, section: "HISTÓRICO" },
  { href: "/snapshots", label: "Snapshots", icon: ArrowLeftRight, section: "HISTÓRICO" },
  { href: "/audit", label: "Auditoria", icon: ScrollText, section: "HISTÓRICO" },
];

export function ConsoleGuard({ children }: { children: ReactNode }) {
  const router = useRouter();
  const { operator, loading } = useAuth();

  useEffect(() => {
    if (!loading && !operator) router.replace("/login");
  }, [loading, operator, router]);

  if (!loading && !operator) {
    return (
      <main className="mx-auto max-w-xl p-6">
        <LoadingState label="Redirecionando para o login..." />
      </main>
    );
  }

  if (loading || !operator) {
    return (
      <main className="mx-auto max-w-xl p-6">
        <LoadingState label="Validando sessão do operador..." />
      </main>
    );
  }

  return <ConsoleShell>{children}</ConsoleShell>;
}

function ConsoleShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { operator, logout } = useAuth();
  const [logoutError, setLogoutError] = useState<string | null>(null);

  async function handleLogout() {
    try {
      await logout();
      router.replace("/login");
    } catch {
      setLogoutError("Não foi possível encerrar a sessão.");
    }
  }

  return (
    <div className="min-h-screen bg-background text-on-surface md:grid md:grid-cols-[232px_minmax(0,1fr)]">
      <a
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:bg-primary focus:px-4 focus:py-2 focus:text-on-primary"
        href="#main-content"
      >
        Pular para o conteúdo
      </a>
      <aside className="border-b border-border bg-surface md:flex md:min-h-screen md:flex-col md:border-b-0 md:border-r">
        <div className="flex items-center gap-3 border-b border-border px-4 py-4">
          <div className="grid h-9 w-9 place-items-center border border-secondary/50 bg-secondary/10 text-secondary">
            <ShieldCheck size={18} aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <p className="truncate text-sm font-semibold tracking-tight">Sophos Web Manager</p>
            <p className="font-mono text-[9px] uppercase tracking-[0.12em] text-on-surface-subtle">
              Console NOC · local
            </p>
          </div>
        </div>

        <nav
          aria-label="Navegação principal"
          className="flex gap-1 overflow-x-auto px-2 py-2 md:block md:flex-1 md:space-y-4 md:overflow-visible md:px-2 md:py-4"
        >
          {navigation.map((item, index) => {
            const active =
              item.href === "/"
                ? pathname === "/"
                : pathname === item.href || pathname.startsWith(item.href + "/");
            const showSection = index === 0 || navigation[index - 1]?.section !== item.section;
            const Icon = item.icon;

            return (
              <div key={item.href} className="shrink-0 md:mb-1">
                {showSection ? (
                  <p className="hidden px-2 pb-1 font-mono text-[9px] uppercase tracking-[0.14em] text-on-surface-subtle md:block">
                    {item.section}
                  </p>
                ) : null}
                <Link
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={[
                    "flex min-h-9 items-center gap-2 border px-2.5 text-xs font-medium transition-colors",
                    active
                      ? "border-secondary/40 bg-secondary/10 text-on-surface"
                      : "border-transparent text-on-surface-muted hover:border-border hover:bg-surface-elevated hover:text-on-surface",
                  ].join(" ")}
                >
                  <Icon size={15} aria-hidden="true" />
                  <span className="whitespace-nowrap">{item.label}</span>
                  {active ? <span className="ml-auto hidden h-1.5 w-1.5 bg-secondary md:block" /> : null}
                </Link>
              </div>
            );
          })}
        </nav>

        <div className="hidden border-t border-border p-3 md:block">
          <div className="mb-2 flex items-center gap-2 px-1">
            <span className="grid h-7 w-7 place-items-center border border-border-strong bg-surface-sunken font-mono text-[10px] uppercase text-secondary">
              {operator?.username.slice(0, 2) || "OP"}
            </span>
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold">{operator?.username}</p>
              <p className="font-mono text-[9px] uppercase text-on-surface-subtle">{operator?.role}</p>
            </div>
          </div>
          <Button variant="quiet" className="w-full justify-start" onClick={handleLogout}>
            <LogOut size={14} aria-hidden="true" />
            Encerrar sessão
          </Button>
          {logoutError ? <p className="mt-2 text-xs text-error">{logoutError}</p> : null}
        </div>
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-20 flex min-h-12 items-center justify-between gap-3 border-b border-border bg-background px-4 sm:px-6">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.1em] text-on-surface-muted">
            <span className="h-1.5 w-1.5 bg-success" aria-hidden="true" />
            Sessão autenticada
            <span className="text-border-strong">/</span>
            <span className="text-on-surface">{operator?.username}</span>
          </div>
          <Button
            variant="quiet"
            className="min-h-8 px-2 text-xs md:hidden"
            onClick={handleLogout}
            aria-label="Encerrar sessão"
          >
            <LogOut size={15} aria-hidden="true" />
          </Button>
          <div className="hidden items-center gap-2 sm:flex">
            <ClipboardList size={14} className="text-on-surface-subtle" aria-hidden="true" />
            <span className="font-mono text-[10px] uppercase tracking-wide text-on-surface-subtle">
              Operação segura · dry-run obrigatório
            </span>
          </div>
        </header>
        {logoutError ? (
          <div className="px-4 pt-3 sm:px-6">
            <InlineMessage tone="error">{logoutError}</InlineMessage>
          </div>
        ) : null}
        <main id="main-content" className="mx-auto w-full max-w-[1600px] p-4 sm:p-6">
          {children}
        </main>
      </div>
    </div>
  );
}
