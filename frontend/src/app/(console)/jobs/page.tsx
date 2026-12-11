"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";
import { Button, EmptyState, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, SelectInput, StatusBadge } from "@/components/ui";
import { jobsApi } from "@/lib/api";
import { formatDateTime, formatModule, formatOperation, getErrorMessage } from "@/lib/format";
import type { Job } from "@/types/api";

const terminalStatuses = ["completed", "dry_run_completed", "partial_success", "failed"];

export default function JobsPage() {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [moduleFilter, setModuleFilter] = useState("ALL");
  const [selectedJobId, setSelectedJobId] = useState<number | null>(null);
  const [selectedJob, setSelectedJob] = useState<Job | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const result = await jobsApi.list({ limit: 200 });
      setJobs(result);
      if (selectedJobId) {
        const updated = result.find((job) => job.id === selectedJobId);
        if (updated) setSelectedJob(updated);
      }
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [selectedJobId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!selectedJobId) return;

    let mounted = true;
    setStreamError(null);
    const unsubscribe = jobsApi.subscribe(selectedJobId, {
      onEvent: (event) => {
        if (event.status) {
          setSelectedJob((current) =>
            current ? { ...current, status: event.status as string } : current
          );
        }
        if (event.item) {
          const incoming = event.item;
          setSelectedJob((current) => {
            if (!current) return current;
            const items = current.items || [];
            const found = items.some((item) => item.id === incoming.id);
            return {
              ...current,
              items: found
                ? items.map((item) => item.id === incoming.id ? incoming : item)
                : [...items, incoming],
            };
          });
        }
        if (event.event === "done") {
          void jobsApi.get(selectedJobId).then((job) => {
            if (mounted) {
              setSelectedJob(job);
              void refresh();
            }
          }).catch((cause) => {
            if (mounted) setStreamError(getErrorMessage(cause));
          });
        }
      },
      onError: () => setStreamError("SSE desconectado. Atualize o job para consultar o estado atual."),
    });
    void jobsApi.get(selectedJobId).then((job) => {
      if (mounted) setSelectedJob(job);
    }).catch((cause) => {
      if (mounted) setStreamError(getErrorMessage(cause));
    });
    return () => {
      mounted = false;
      unsubscribe();
    };
  }, [selectedJobId, refresh]);

  const filteredJobs = useMemo(
    () => jobs.filter((job) =>
      (statusFilter === "ALL" || job.status === statusFilter) &&
      (moduleFilter === "ALL" || job.module === moduleFilter)
    ),
    [jobs, statusFilter, moduleFilter]
  );

  return (
    <>
      <PageHeader
        eyebrow="Histórico · execuções"
        title="Jobs"
        description="Acompanhe simulações e aplicações por firewall, com diffs, códigos de resposta e snapshots restauráveis."
        actions={<Button variant="secondary" onClick={() => void refresh()} disabled={loading}><RefreshCw size={14} aria-hidden="true" /> Atualizar</Button>}
      />
      {error ? <div className="mb-4"><InlineMessage tone="error">{error}</InlineMessage></div> : null}

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
        <Panel>
          <PanelHeading
            eyebrow="Fila e histórico"
            title="Operações recentes"
            detail={loading ? "Carregando..." : filteredJobs.length + " de " + jobs.length + " jobs"}
            action={<Link href="/snapshots" className="text-xs font-semibold text-secondary hover:text-on-surface">Abrir snapshots</Link>}
          />
          <div className="grid gap-3 border-b border-border p-3 sm:grid-cols-2">
            <label className="block">
              <span className="mb-1.5 block text-xs font-semibold">Módulo</span>
              <SelectInput value={moduleFilter} onChange={(event) => setModuleFilter(event.target.value)}>
                <option value="ALL">Todos</option>
                <option value="access-profiles">Perfis de acesso</option>
                <option value="users">Usuários</option>
                <option value="hosts">Hosts</option>
                <option value="firewall-rules">Regras de firewall</option>
              </SelectInput>
            </label>
            <label className="block">
              <span className="mb-1.5 block text-xs font-semibold">Estado</span>
              <SelectInput value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
                <option value="ALL">Todos</option>
                <option value="pending">Na fila</option><option value="running">Executando</option>
                <option value="dry_run_completed">Dry-run concluído</option><option value="completed">Concluído</option>
                <option value="partial_success">Parcial</option><option value="failed">Falhou</option>
              </SelectInput>
            </label>
          </div>
          {loading ? <div className="p-4"><LoadingState label="Carregando jobs..." /></div> : null}
          {!loading && filteredJobs.length === 0 ? (
            <div className="p-4"><EmptyState title="Nenhum job encontrado" detail="Operações iniciadas nos módulos aparecerão aqui." /></div>
          ) : null}
          <div className="divide-y divide-border">
            {filteredJobs.map((job) => (
              <button
                key={job.id}
                type="button"
                onClick={() => setSelectedJobId(job.id)}
                aria-pressed={selectedJobId === job.id}
                className={[
                  "grid w-full gap-2 px-4 py-3 text-left transition-colors sm:grid-cols-[minmax(0,1fr)_auto]",
                  selectedJobId === job.id ? "bg-secondary/10" : "hover:bg-surface-elevated/50",
                ].join(" ")}
              >
                <span className="min-w-0">
                  <span className="block truncate text-xs font-semibold">#{job.id} · {formatModule(job.module)}</span>
                  <span className="mt-1 block text-[11px] text-on-surface-muted">{formatOperation(job.operation)} · {job.dry_run ? "Dry-run" : "Aplicação real"}</span>
                  <span className="mt-1 block font-mono text-[9px] text-on-surface-subtle">{formatDateTime(job.created_at)} · {job.total_items || 0} host(s) · operador {job.operator_username || "—"}</span>
                </span>
                <span className="flex items-center gap-2 sm:justify-end">
                  <span className="font-mono text-[10px] text-on-surface-subtle">{job.success_count || 0} ok / {job.failed_count || 0} falhas</span>
                  <StatusBadge status={job.status} />
                </span>
              </button>
            ))}
          </div>
        </Panel>

        <Panel>
          <PanelHeading
            eyebrow={selectedJob ? "Detalhe do job #" + selectedJob.id : "Inspeção"}
            title={selectedJob ? formatModule(selectedJob.module) + " · " + formatOperation(selectedJob.operation) : "Selecione uma operação"}
            detail={selectedJob ? formatDateTime(selectedJob.created_at) + (selectedJob.dry_run ? " · modo dry-run" : " · alteração real") : "O resultado por firewall será exibido aqui."}
            action={selectedJob ? <StatusBadge status={selectedJob.status} /> : undefined}
          />
          {streamError ? <div className="m-3"><InlineMessage tone="warning">{streamError}</InlineMessage></div> : null}
          {!selectedJob && !loading ? (
            <div className="p-4"><EmptyState title="Nenhum job selecionado" detail="Escolha um item na lista para ver progresso, resposta e diff por host." /></div>
          ) : null}
          {selectedJob ? (
            <>
              <div className="grid grid-cols-3 border-b border-border bg-surface-sunken">
                <JobMetric label="Hosts" value={selectedJob.total_items || selectedJob.items?.length || 0} />
                <JobMetric label="Concluídos" value={selectedJob.success_count || 0} />
                <JobMetric label="Falhas" value={selectedJob.failed_count || 0} />
              </div>
              <div className="divide-y divide-border">
                {(selectedJob.items || []).map((item) => (
                  <article key={item.id} className="space-y-2 px-4 py-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold">{item.firewall_name}</p>
                        <p className="mt-0.5 font-mono text-[9px] text-on-surface-subtle">API {item.api_version_used || "—"} · HTTP/XML {item.response_code || "—"}</p>
                      </div>
                      <StatusBadge status={item.status} />
                    </div>
                    <p className="text-xs text-on-surface-muted">{item.message || "Aguardando conclusão."}</p>
                    {item.diff_summary ? (
                      <details>
                        <summary className="cursor-pointer font-mono text-[9px] uppercase tracking-wide text-secondary">Inspecionar diff</summary>
                        <pre className="mt-2 max-h-56 overflow-auto border border-border bg-surface-sunken p-3 font-mono text-[10px] leading-relaxed text-on-surface-muted">
                          {typeof item.diff_summary === "string" ? item.diff_summary : JSON.stringify(item.diff_summary, null, 2)}
                        </pre>
                      </details>
                    ) : null}
                    {item.can_rollback && item.snapshot_id ? (
                      <Link href="/snapshots" className="inline-block text-[10px] font-semibold text-secondary underline underline-offset-2">
                        Snapshot #{item.snapshot_id} · abrir reversões
                      </Link>
                    ) : null}
                  </article>
                ))}
                {selectedJob.items?.length === 0 ? <div className="p-4"><LoadingState label="Aguardando resultado por host..." /></div> : null}
              </div>
              {terminalStatuses.includes(selectedJob.status) ? (
                <div className="border-t border-border px-4 py-3 text-xs text-on-surface-subtle">
                  Job finalizado. {selectedJob.dry_run ? "Nenhuma configuração foi gravada." : "Consulte snapshots para reversão por host."}
                </div>
              ) : null}
            </>
          ) : null}
        </Panel>
      </div>
    </>
  );
}

function JobMetric({ label, value }: { label: string; value: number }) {
  return (
    <div className="border-r border-border px-3 py-3 last:border-r-0">
      <p className="font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">{label}</p>
      <p className="mt-1 font-mono text-xl tabular-nums">{value}</p>
    </div>
  );
}
