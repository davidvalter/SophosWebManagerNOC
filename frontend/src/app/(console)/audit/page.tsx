"use client";

import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { Button, EmptyState, Field, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, SelectInput, TextInput } from "@/components/ui";
import { auditApi, firewallsApi } from "@/lib/api";
import { formatDateTime, getErrorMessage } from "@/lib/format";
import type { AuditLog, Firewall } from "@/types/api";

export default function AuditPage() {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [firewalls, setFirewalls] = useState<Firewall[]>([]);
  const [firewallId, setFirewallId] = useState("");
  const [action, setAction] = useState("");
  const [appliedFirewallId, setAppliedFirewallId] = useState("");
  const [appliedAction, setAppliedAction] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const [entries, fleet] = await Promise.all([
        auditApi.list({
          limit: 100,
          ...(appliedFirewallId ? { firewall_id: Number(appliedFirewallId) } : {}),
          ...(appliedAction.trim() ? { action: appliedAction.trim() } : {}),
        }),
        firewallsApi.list(),
      ]);
      setLogs(entries);
      setFirewalls(fleet);
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [appliedFirewallId, appliedAction]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <>
      <PageHeader
        eyebrow="Histórico · rastreabilidade"
        title="Auditoria"
        description="Eventos de autenticação, inventário, sondas e operações registrados pelo backend."
        actions={<Button variant="secondary" onClick={() => void refresh()} disabled={loading}><RefreshCw size={14} aria-hidden="true" /> Atualizar</Button>}
      />
      {error ? <div className="mb-4"><InlineMessage tone="error">{error}</InlineMessage></div> : null}
      <Panel>
        <PanelHeading eyebrow="Registros recentes" title="Trilha de auditoria" detail={loading ? "Consultando..." : logs.length + " eventos · limite 100"} />
        <div className="grid gap-3 border-b border-border p-3 sm:grid-cols-[220px_minmax(200px,1fr)_auto] sm:items-end">
          <Field label="Firewall">
            <SelectInput value={firewallId} onChange={(event) => setFirewallId(event.target.value)}>
              <option value="">Todos os firewalls</option>
              {firewalls.map((firewall) => <option key={firewall.id} value={firewall.id}>{firewall.name}</option>)}
            </SelectInput>
          </Field>
          <Field label="Ação exata" hint="Ex.: firewall.probe_batch, job.create, auth.login">
            <TextInput value={action} onChange={(event) => setAction(event.target.value)} placeholder="Filtrar pelo nome da ação" onKeyDown={(event) => { if (event.key === "Enter") { setAppliedFirewallId(firewallId); setAppliedAction(action.trim()); } }} />
          </Field>
          <Button variant="primary" onClick={() => { setAppliedFirewallId(firewallId); setAppliedAction(action.trim()); }}><RefreshCw size={14} aria-hidden="true" /> Aplicar filtros</Button>
        </div>
        {loading ? <div className="p-4"><LoadingState label="Carregando auditoria..." /></div> : null}
        {!loading && logs.length === 0 ? (
          <div className="p-4"><EmptyState title="Nenhum evento encontrado" detail="Tente limpar os filtros ou execute uma operação para gerar novos registros." /></div>
        ) : null}
        {logs.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse text-left">
              <thead>
                <tr className="bg-surface-elevated font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
                  <th className="px-4 py-2.5 font-medium">Data</th>
                  <th className="px-3 py-2.5 font-medium">Operador</th>
                  <th className="px-3 py-2.5 font-medium">Ação</th>
                  <th className="px-3 py-2.5 font-medium">Alvo</th>
                  <th className="px-3 py-2.5 font-medium">IP</th>
                  <th className="px-3 py-2.5 font-medium">Detalhes</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <tr key={log.id} className="border-t border-border align-top hover:bg-surface-elevated/40">
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[10px] text-on-surface-muted">{formatDateTime(log.created_at)}</td>
                    <td className="px-3 py-3 text-xs">{log.operator_username || "Sistema"}</td>
                    <td className="px-3 py-3">
                      <span className="font-mono text-[10px] text-secondary">{log.action}</span>
                      {log.status ? <span className="mt-1 block text-[9px] text-on-surface-subtle">{log.status}</span> : null}
                    </td>
                    <td className="px-3 py-3 text-xs">
                      <span className="block">{log.firewall_name || log.resource_type}</span>
                      <span className="font-mono text-[9px] text-on-surface-subtle">{log.resource_id || "—"}</span>
                    </td>
                    <td className="px-3 py-3 font-mono text-[10px] text-on-surface-muted">{log.ip_address || "—"}</td>
                    <td className="max-w-[360px] px-3 py-3">
                      <details>
                        <summary className="cursor-pointer text-[10px] text-secondary">Inspecionar</summary>
                        <pre className="mt-2 max-h-48 overflow-auto border border-border bg-surface-sunken p-2 font-mono text-[9px] leading-relaxed text-on-surface-muted">
                          {typeof log.details === "string" ? log.details : JSON.stringify(log.details || {}, null, 2)}
                        </pre>
                      </details>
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
