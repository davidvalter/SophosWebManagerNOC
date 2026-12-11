"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, Undo2 } from "lucide-react";
import { canOperate, useAuth } from "@/components/auth-provider";
import { Button, EmptyState, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, StatusBadge } from "@/components/ui";
import { jobsApi, snapshotsApi } from "@/lib/api";
import { formatDateTime, formatModule, formatOperation, getErrorMessage } from "@/lib/format";
import type { Job, JobItem } from "@/types/api";

interface SnapshotRow {
  job: Job;
  item: JobItem;
}

export default function SnapshotsPage() {
  const { operator } = useAuth();
  const writable = canOperate(operator?.role);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [confirmId, setConfirmId] = useState<number | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      setJobs(await jobsApi.list({ limit: 200 }));
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const snapshots = useMemo<SnapshotRow[]>(
    () => jobs.flatMap((job) =>
      (job.items || [])
        .filter(
          (item): item is JobItem & { snapshot_id: number } =>
            item.can_rollback && item.snapshot_id !== null
        )
        .map((item) => ({ job, item }))
    ),
    [jobs]
  );

  async function rollback(snapshotId: number) {
    setBusyId(snapshotId);
    setError(null);
    setNotice(null);
    try {
      const result = await snapshotsApi.rollback(snapshotId);
      setNotice("Snapshot #" + result.snapshot_id + ": " + result.message);
      setConfirmId(null);
      await refresh();
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Histórico · proteção de alterações"
        title="Snapshots e reversões"
        description="Snapshots são capturados por firewall antes de cada Set bem-sucedido e podem ser restaurados individualmente."
        actions={<Button variant="secondary" onClick={() => void refresh()} disabled={loading}><RefreshCw size={14} aria-hidden="true" /> Atualizar</Button>}
      />
      {error ? <div className="mb-4"><InlineMessage tone="error">{error}</InlineMessage></div> : null}
      {notice ? <div className="mb-4"><InlineMessage tone="success">{notice}</InlineMessage></div> : null}
      {!writable ? <div className="mb-4"><InlineMessage tone="info">Seu papel permite consultar snapshots, mas reversões exigem admin ou operator.</InlineMessage></div> : null}

      <Panel>
        <PanelHeading
          eyebrow="Restauração por host"
          title="Snapshots restauráveis"
          detail={loading ? "Carregando..." : snapshots.length + " snapshot(s) disponível(is)"}
        />
        {loading ? <div className="p-4"><LoadingState label="Carregando snapshots..." /></div> : null}
        {!loading && snapshots.length === 0 ? (
          <div className="p-4"><EmptyState title="Nenhum snapshot restaurável" detail="Snapshots aparecem após uma aplicação real bem-sucedida em pelo menos um firewall." /></div>
        ) : null}
        {snapshots.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[850px] border-collapse text-left">
              <thead>
                <tr className="bg-surface-elevated font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
                  <th className="px-4 py-2.5 font-medium">Snapshot</th>
                  <th className="px-3 py-2.5 font-medium">Firewall</th>
                  <th className="px-3 py-2.5 font-medium">Operação</th>
                  <th className="px-3 py-2.5 font-medium">Resultado</th>
                  <th className="px-3 py-2.5 font-medium">Data</th>
                  <th className="px-3 py-2.5 text-right font-medium">Ação</th>
                </tr>
              </thead>
              <tbody>
                {snapshots.map(({ job, item }) => (
                  <tr key={item.snapshot_id} className="border-t border-border hover:bg-surface-elevated/40">
                    <td className="px-4 py-3 font-mono text-xs">#{item.snapshot_id}</td>
                    <td className="px-3 py-3">
                      <p className="text-xs font-semibold">{item.firewall_name}</p>
                      <p className="mt-0.5 font-mono text-[9px] text-on-surface-subtle">Job #{job.id} · host item #{item.id}</p>
                    </td>
                    <td className="px-3 py-3">
                      <p className="text-xs">{formatModule(job.module)}</p>
                      <p className="text-[10px] text-on-surface-subtle">{formatOperation(job.operation)}</p>
                    </td>
                    <td className="px-3 py-3"><StatusBadge status={item.status} /></td>
                    <td className="px-3 py-3 font-mono text-[10px] text-on-surface-muted">{formatDateTime(item.updated_at || job.created_at)}</td>
                    <td className="px-3 py-3 text-right">
                      {confirmId === item.snapshot_id ? (
                        <div className="inline-flex flex-wrap justify-end gap-1">
                          <Button variant="quiet" className="min-h-8 px-2 text-[10px]" onClick={() => setConfirmId(null)}>Cancelar</Button>
                          <Button variant="danger" className="min-h-8 px-2 text-[10px]" onClick={() => void rollback(item.snapshot_id!)} disabled={busyId === item.snapshot_id}>
                            {busyId === item.snapshot_id ? "Revertendo..." : "Confirmar"}
                          </Button>
                        </div>
                      ) : (
                        <Button variant="danger" className="min-h-8 px-2 text-[10px]" onClick={() => setConfirmId(item.snapshot_id)} disabled={!writable || busyId !== null}>
                          <Undo2 size={13} aria-hidden="true" /> Reverter
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </Panel>
    </>
  );
}
