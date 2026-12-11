"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Activity, ArrowRight, RefreshCw, ScanSearch, Server } from "lucide-react";
import { Button, EmptyState, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, StatusBadge } from "@/components/ui";
import { canOperate, useAuth } from "@/components/auth-provider";
import { firewallsApi, jobsApi } from "@/lib/api";
import { formatDateTime, formatModule, formatOperation, getErrorMessage } from "@/lib/format";
import type { Firewall, Job } from "@/types/api";

export function Dashboard() {
  const { operator } = useAuth();
  const [firewalls, setFirewalls] = useState<Firewall[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [probing, setProbing] = useState(false);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const [fleet, recentJobs] = await Promise.all([
        firewallsApi.list(),
        jobsApi.list({ limit: 6 }),
      ]);
      setFirewalls(fleet);
      setJobs(recentJobs);
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const counts = useMemo(() => {
    const values = { online: 0, offline: 0, attention: 0, credentials: 0 };
    for (const firewall of firewalls) {
      if (firewall.connectivity_status === "ONLINE") values.online += 1;
      else if (firewall.connectivity_status === "OFFLINE") values.offline += 1;
      else if (firewall.connectivity_status !== "UNKNOWN") values.attention += 1;
      if (firewall.has_credentials) values.credentials += 1;
    }
    return values;
  }, [firewalls]);

  async function probeFleet() {
    setProbing(true);
    setNotice(null);
    setError(null);
    try {
      const result = await firewallsApi.probe();
      const online = result.results.filter((item) => item.connectivity_status === "ONLINE").length;
      setNotice("Sonda concluída: " + online + " de " + result.probed_count + " firewalls online.");
      await refresh();
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setProbing(false);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Centro de operações · visão geral"
        title="Estado da frota"
        description="Conectividade, versões e operações recentes dos firewalls cadastrados."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => void refresh()} disabled={loading}>
              <RefreshCw size={14} aria-hidden="true" />
              Atualizar
            </Button>
            <Button
              variant="primary"
              onClick={probeFleet}
              disabled={!canOperate(operator?.role) || probing}
              title={!canOperate(operator?.role) ? "Seu perfil pode consultar, mas não pode executar sondas." : undefined}
            >
              <ScanSearch size={15} aria-hidden="true" />
              {probing ? "Sondando frota..." : "Sondar frota"}
            </Button>
          </div>
        }
      />

      {error ? <div className="mb-4"><InlineMessage tone="error">{error}</InlineMessage></div> : null}
      {notice ? <div className="mb-4"><InlineMessage tone="success">{notice}</InlineMessage></div> : null}

      <section aria-label="Resumo da frota" className="mb-5 grid grid-cols-2 border border-border bg-border sm:grid-cols-4">
        <Metric label="Firewalls" value={loading ? "—" : String(firewalls.length)} detail="no inventário" icon={<Server size={14} />} />
        <Metric label="Online" value={loading ? "—" : String(counts.online)} detail="com API acessível" tone="success" />
        <Metric label="Requer atenção" value={loading ? "—" : String(counts.offline + counts.attention)} detail="offline ou com erro" tone="warning" />
        <Metric label="Cofre configurado" value={loading ? "—" : counts.credentials + "/" + firewalls.length} detail="credenciais por firewall" icon={<Activity size={14} />} />
      </section>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.55fr)_minmax(320px,0.85fr)]">
        <Panel>
          <PanelHeading
            eyebrow="Telemetria"
            title="Firewalls"
            detail={loading ? "Carregando inventário..." : firewalls.length + " dispositivos cadastrados"}
            action={
              <Link href="/firewalls" className="inline-flex items-center gap-1 text-xs font-semibold text-secondary hover:text-on-surface">
                Abrir inventário <ArrowRight size={13} aria-hidden="true" />
              </Link>
            }
          />
          {loading ? <div className="p-4"><LoadingState label="Carregando firewalls..." /></div> : null}
          {!loading && firewalls.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="Inventário vazio"
                detail="Importe o inventário Ansible ou cadastre o primeiro firewall."
                action={<Link className="text-xs font-semibold text-secondary underline underline-offset-4" href="/firewalls">Abrir inventário</Link>}
              />
            </div>
          ) : null}
          {!loading && firewalls.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[690px] border-collapse text-left">
                <thead>
                  <tr className="bg-surface-elevated font-mono text-[9px] uppercase tracking-[0.1em] text-on-surface-subtle">
                    <th className="px-4 py-2.5 font-medium">Firewall</th>
                    <th className="px-3 py-2.5 font-medium">IP ativo</th>
                    <th className="px-3 py-2.5 font-medium">SFOS / API</th>
                    <th className="px-3 py-2.5 font-medium">Estado</th>
                    <th className="px-3 py-2.5 font-medium">Último contato</th>
                  </tr>
                </thead>
                <tbody>
                  {firewalls.slice(0, 9).map((firewall) => (
                    <tr key={firewall.id} className="border-t border-border hover:bg-surface-elevated/50">
                      <td className="px-4 py-3">
                        <Link href="/firewalls" className="text-sm font-semibold text-on-surface hover:text-secondary">{firewall.name}</Link>
                        <p className="mt-0.5 font-mono text-[10px] text-on-surface-subtle">
                          {firewall.group_name || firewall.candidate_ips.join(", ")}
                        </p>
                      </td>
                      <td className="px-3 py-3 font-mono text-xs text-on-surface-muted">{firewall.active_ip || "—"}</td>
                      <td className="px-3 py-3">
                        <span className="block text-xs text-on-surface">{firewall.sfos_version || "—"}</span>
                        <span className="font-mono text-[10px] text-on-surface-subtle">{firewall.api_version || "API —"}</span>
                      </td>
                      <td className="px-3 py-3"><StatusBadge status={firewall.connectivity_status} /></td>
                      <td className="px-3 py-3 font-mono text-[10px] text-on-surface-subtle">{formatDateTime(firewall.last_seen_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {firewalls.length > 9 ? (
                <div className="border-t border-border px-4 py-2 text-xs text-on-surface-subtle">
                  Exibindo 9 de {firewalls.length}. <Link className="text-secondary underline underline-offset-2" href="/firewalls">Ver todos</Link>
                </div>
              ) : null}
            </div>
          ) : null}
        </Panel>

        <Panel>
          <PanelHeading
            eyebrow="Execução"
            title="Jobs recentes"
            detail="Simulações e aplicações em lote"
            action={<Link href="/jobs" className="text-xs font-semibold text-secondary hover:text-on-surface">Ver jobs</Link>}
          />
          {loading ? <div className="p-4"><LoadingState label="Carregando jobs..." /></div> : null}
          {!loading && jobs.length === 0 ? (
            <div className="p-4"><EmptyState title="Nenhuma operação ainda" detail="As simulações e aplicações aparecerão aqui." /></div>
          ) : null}
          <ul className="divide-y divide-border">
            {jobs.map((job) => (
              <li key={job.id}>
                <Link href="/jobs" className="block px-4 py-3 transition-colors hover:bg-surface-elevated/50">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold">#{job.id} · {formatModule(job.module)}</p>
                      <p className="mt-1 text-[11px] text-on-surface-muted">
                        {formatOperation(job.operation)}{job.dry_run ? " · Dry-run" : " · Aplicação"}
                      </p>
                    </div>
                    <StatusBadge status={job.status} />
                  </div>
                  <p className="mt-2 font-mono text-[9px] text-on-surface-subtle">{formatDateTime(job.created_at)}</p>
                </Link>
              </li>
            ))}
          </ul>
        </Panel>
      </div>
    </>
  );
}

function Metric({
  label,
  value,
  detail,
  tone = "default",
  icon,
}: {
  label: string;
  value: string;
  detail: string;
  tone?: "default" | "success" | "warning";
  icon?: ReactNode;
}) {
  const valueColor =
    tone === "success" ? "text-success" : tone === "warning" ? "text-warning" : "text-on-surface";
  return (
    <div className="min-w-0 bg-surface px-3 py-3 sm:px-4">
      <div className="flex items-center justify-between gap-2">
        <p className="font-mono text-[9px] uppercase tracking-[0.1em] text-on-surface-subtle">{label}</p>
        {icon ? <span className="text-secondary">{icon}</span> : null}
      </div>
      <p className={["mt-2 font-mono text-2xl tabular-nums", valueColor].join(" ")}>{value}</p>
      <p className="mt-1 truncate text-[10px] text-on-surface-subtle">{detail}</p>
    </div>
  );
}
