"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Check, ChevronDown, RefreshCw, ScanSearch, Square } from "lucide-react";
import { canOperate, useAuth } from "@/components/auth-provider";
import { ModuleActionForm } from "@/components/module-action-form";
import { Button, EmptyState, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, SelectInput, StatusBadge, TextInput } from "@/components/ui";
import { firewallsApi, jobsApi, modulesApi } from "@/lib/api";
import { formatDateTime, formatModule, formatOperation, getErrorMessage } from "@/lib/format";
import type { Firewall, InspectOptions, InspectResponse, Job, JobItem, SophosModule } from "@/types/api";

interface ModuleDefinition {
  title: string;
  entityName: string;
  description: string;
}

const definitions: Record<SophosModule, ModuleDefinition> = {
  "access-profiles": {
    title: "Perfis de acesso",
    entityName: "AdministrationProfile",
    description: "Consulte perfis administrativos, aplique o modelo aprovado e revise alterações antes de gravar.",
  },
  users: {
    title: "Usuários",
    entityName: "User",
    description: "Filtre usuários sem expor hashes ou senhas e atribua perfis em lote.",
  },
  hosts: {
    title: "Hosts",
    entityName: "IPHost · FQDNHost · IPHostGroup",
    description: "Consulte e cadastre endereços, redes, FQDNs e grupos de hosts.",
  },
  "firewall-rules": {
    title: "Regras de firewall",
    entityName: "FirewallRule",
    description: "Revise dependências, simule mudanças e aplique regras com snapshot anterior.",
  },
};

type InspectionState = InspectResponse<Record<string, unknown>>;

interface DryRunContext {
  operation: string;
  payload: Record<string, unknown>;
  jobId: number;
}

function entityName(entity: Record<string, unknown>, module?: SophosModule) {
  if (module === "users") return String(entity.username || entity.name || "Entidade sem nome");
  return String(entity.name || entity.username || "Entidade sem nome");
}

function displayValue(value: unknown) {
  if (Array.isArray(value)) return value.map((item) => String(item)).join(", ") || "—";
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "object") return JSON.stringify(value) ?? "—";
  return String(value);
}

function isTerminal(status: string) {
  return ["completed", "dry_run_completed", "partial_success", "failed"].includes(status);
}

function familyOf(firewall: Firewall) {
  return firewall.sfos_version?.match(/\d{2}/)?.[0] || "";
}

function columnsFor(module: SophosModule) {
  if (module === "users") return ["username", "name", "user_type", "profile", "status"];
  if (module === "access-profiles") return ["name", "description", "permissions"];
  if (module === "hosts") return ["name", "kind", "host_type", "ip_address", "fqdn", "members"];
  return ["name", "description", "status", "action", "source_zones", "destination_zones"];
}

export function ModuleWorkbench({ module }: { module: SophosModule }) {
  const definition = definitions[module];
  const { operator } = useAuth();
  const writable = canOperate(operator?.role);
  const [firewalls, setFirewalls] = useState<Firewall[]>([]);
  const [fleetLoading, setFleetLoading] = useState(true);
  const [inspectFirewallId, setInspectFirewallId] = useState("");
  const [selectedFirewallIds, setSelectedFirewallIds] = useState<number[]>([]);
  const [familyFilter, setFamilyFilter] = useState("ALL");
  const [inspection, setInspection] = useState<InspectionState | null>(null);
  const [profileNames, setProfileNames] = useState<string[]>([]);
  const [inspectionLoading, setInspectionLoading] = useState(false);
  const [inspectionError, setInspectionError] = useState<string | null>(null);
  const [hostKind, setHostKind] = useState("all");
  const [userType, setUserType] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const selectionInitialized = useRef(false);
  const [selectedNames, setSelectedNames] = useState<string[]>([]);
  const [selectedEntity, setSelectedEntity] = useState<Record<string, unknown>>();
  const [activeJobId, setActiveJobId] = useState<number | null>(null);
  const [activeJob, setActiveJob] = useState<Job | null>(null);
  const [dryRunContext, setDryRunContext] = useState<DryRunContext | null>(null);
  const [working, setWorking] = useState(false);
  const [confirmApply, setConfirmApply] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [pageError, setPageError] = useState<string | null>(null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadInspection = useCallback(
    async (firewallId: number, options: InspectOptions = {}) => {
      setInspectionLoading(true);
      setInspectionError(null);
      try {
        const [result, profiles] = await Promise.all([
          modulesApi.inspect<Record<string, unknown>>(module, firewallId, options),
          module === "users"
            ? modulesApi.inspect<Record<string, unknown>>("access-profiles", firewallId, { search: "" })
            : Promise.resolve(null),
        ]);
        setInspection(result);
        setSelectedNames([]);
        setSelectedEntity(undefined);
        if (profiles) {
          setProfileNames(profiles.entities.map((item) => String(item.name || "")).filter(Boolean));
        }
      } catch (cause) {
        setInspectionError(getErrorMessage(cause));
      } finally {
        setInspectionLoading(false);
      }
    },
    [module]
  );

  const refreshFleet = useCallback(async () => {
    setPageError(null);
    try {
      const items = await firewallsApi.list();
      setFirewalls(items);
      if (selectionInitialized.current) {
        setSelectedFirewallIds((current) =>
          current.filter((id) => items.some((firewall) => firewall.id === id))
        );
      } else {
        selectionInitialized.current = true;
        setSelectedFirewallIds(
          items
          .filter((firewall) => firewall.connectivity_status === "ONLINE" && firewall.has_credentials)
          .map((firewall) => firewall.id)
        );
      }
      setInspectFirewallId((current) => {
        if (current && items.some((firewall) => firewall.id === Number(current))) return current;
        const target = items.find((firewall) => firewall.connectivity_status === "ONLINE") || items[0];
        return target ? String(target.id) : "";
      });
    } catch (cause) {
      setPageError(getErrorMessage(cause));
    } finally {
      setFleetLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshFleet();
  }, [refreshFleet]);

  useEffect(() => {
    if (inspectFirewallId) void loadInspection(Number(inspectFirewallId));
  }, [inspectFirewallId, loadInspection]);

  useEffect(() => {
    if (!activeJobId) return;
    let mounted = true;
    const unsubscribe = jobsApi.subscribe(activeJobId, {
      onEvent: (event) => {
        if (event.status) {
          setActiveJob((current) =>
            current ? { ...current, status: event.status as string } : current
          );
        }
        if (event.item) {
          setActiveJob((current) => {
            if (!current) return current;
            const items = current.items || [];
            const found = items.some((item) => item.id === event.item?.id);
            const nextItems = found
              ? items.map((item) => item.id === event.item?.id ? event.item as JobItem : item)
              : [...items, event.item as JobItem];
            return { ...current, items: nextItems };
          });
        }
        if (event.event === "done") {
          void jobsApi.get(activeJobId).then((job) => {
            if (mounted) {
              setActiveJob(job);
              setWorking(false);
              if (job.dry_run) setNotice("Dry-run finalizado. Revise o diff por firewall antes de aplicar.");
              else setNotice("Aplicação finalizada. Consulte os snapshots dos hosts alterados.");
              if (inspectFirewallId) void loadInspection(Number(inspectFirewallId));
            }
          }).catch((cause) => {
            if (mounted) {
              setStreamError(getErrorMessage(cause));
              setWorking(false);
            }
          });
        }
      },
      onError: () => setStreamError("A transmissão SSE foi interrompida. O estado pode ser atualizado na lista de jobs."),
    });

    void jobsApi.get(activeJobId).then((job) => {
      if (mounted) setActiveJob(job);
    }).catch((cause) => {
      if (mounted) setStreamError(getErrorMessage(cause));
    });

    return () => {
      mounted = false;
      unsubscribe();
    };
  }, [activeJobId, inspectFirewallId, loadInspection]);

  const visibleFirewalls = useMemo(
    () => firewalls.filter((firewall) => familyFilter === "ALL" || familyOf(firewall) === familyFilter),
    [firewalls, familyFilter]
  );
  const entities = inspection?.entities || [];
  const passingDryRunItems = (activeJob?.items || []).filter((item) => item.status === "dry_run");
  const canApply =
    writable &&
    activeJob?.dry_run === true &&
    isTerminal(activeJob.status) &&
    passingDryRunItems.length > 0 &&
    dryRunContext?.jobId === activeJob.id;

  async function submitDryRun(operation: string, payload: Record<string, unknown>) {
    setPageError(null);
    setNotice(null);
    setStreamError(null);
    setConfirmApply(false);
    setDryRunContext(null);
    setActiveJobId(null);
    setActiveJob(null);
    if (selectedFirewallIds.length === 0) {
      setPageError("Selecione ao menos um firewall para a simulação.");
      return;
    }
    setWorking(true);
    try {
      const result = await jobsApi.create({
        module,
        operation,
        firewall_ids: selectedFirewallIds,
        payload,
        dry_run: true,
      });
      setDryRunContext({ operation, payload, jobId: result.job_id });
      setActiveJobId(result.job_id);
      setNotice("Dry-run #" + result.job_id + " iniciado.");
    } catch (cause) {
      setWorking(false);
      setPageError(getErrorMessage(cause));
    }
  }

  async function applyDryRun() {
    if (
      !activeJob ||
      !dryRunContext ||
      dryRunContext.jobId !== activeJob.id ||
      passingDryRunItems.length === 0
    ) return;
    setWorking(true);
    setConfirmApply(false);
    setAcknowledged(false);
    setDryRunContext(null);
    setPageError(null);
    setNotice(null);
    setStreamError(null);
    setActiveJob(null);
    try {
      const result = await jobsApi.create({
        module,
        operation: dryRunContext.operation,
        firewall_ids: passingDryRunItems.map((item) => item.firewall_id),
        payload: dryRunContext.payload,
        dry_run: false,
      });
      setActiveJobId(result.job_id);
      setNotice("Aplicação #" + result.job_id + " iniciada para " + passingDryRunItems.length + " firewall(s).");
    } catch (cause) {
      setWorking(false);
      setPageError(getErrorMessage(cause));
    }
  }

  function toggleFirewall(id: number) {
    setSelectedFirewallIds((current) =>
      current.includes(id) ? current.filter((item) => item !== id) : [...current, id]
    );
  }

  function selectEntity(entity: Record<string, unknown>) {
    const name = entityName(entity, module);
    setSelectedEntity(entity);
    if (module === "users") {
      setSelectedNames((current) =>
        current.includes(name) ? current.filter((item) => item !== name) : [...current, name]
      );
    } else {
      setSelectedNames([name]);
    }
  }

  async function runInspection() {
    await loadInspection(Number(inspectFirewallId), {
      ...(module === "hosts" && hostKind !== "all" ? { kind: hostKind } : {}),
      ...(module === "users" && userType ? { user_type: userType } : {}),
      ...(searchInput.trim() ? { search: searchInput.trim() } : {}),
    });
  }

  const columns = columnsFor(module);

  return (
    <>
      <PageHeader
        eyebrow={"Módulos Sophos · " + definition.entityName}
        title={definition.title}
        description={definition.description}
        actions={
          <Button variant="secondary" onClick={() => void refreshFleet()} disabled={fleetLoading}>
            <RefreshCw size={14} aria-hidden="true" /> Atualizar frota
          </Button>
        }
      />

      {pageError ? <div className="mb-4"><InlineMessage tone="error">{pageError}</InlineMessage></div> : null}
      {notice ? <div className="mb-4"><InlineMessage tone="success">{notice}</InlineMessage></div> : null}
      {!writable ? <div className="mb-4"><InlineMessage tone="info">Modo consulta: seu papel não pode iniciar simulações ou alterações.</InlineMessage></div> : null}

      <Panel className="mb-5">
        <PanelHeading
          eyebrow="Alvos da operação"
          title="Seleção de firewalls"
          detail={selectedFirewallIds.length + " selecionado(s) · aplicação exige dry-run concluído"}
          action={
            <div className="flex gap-2">
              <Button variant="quiet" className="min-h-8 px-2 text-xs" onClick={() => setSelectedFirewallIds(visibleFirewalls.map((firewall) => firewall.id))}>
                <Check size={13} aria-hidden="true" /> Selecionar visíveis
              </Button>
              <Button variant="quiet" className="min-h-8 px-2 text-xs" onClick={() => setSelectedFirewallIds([])}>
                <Square size={13} aria-hidden="true" /> Limpar
              </Button>
            </div>
          }
        />
        <div className="grid gap-3 p-3 sm:grid-cols-[minmax(220px,1fr)_180px]">
          <Field label="Firewall usado para leitura">
            <SelectInput value={inspectFirewallId} onChange={(event) => setInspectFirewallId(event.target.value)} disabled={fleetLoading || firewalls.length === 0}>
              {firewalls.length === 0 ? <option value="">Nenhum firewall</option> : null}
              {firewalls.map((firewall) => (
                <option key={firewall.id} value={firewall.id}>
                  {firewall.name} · {firewall.connectivity_status}
                </option>
              ))}
            </SelectInput>
          </Field>
          <Field label="Filtrar alvos por SFOS">
            <SelectInput value={familyFilter} onChange={(event) => setFamilyFilter(event.target.value)}>
              <option value="ALL">Todas as famílias</option>
              <option value="19">SFOS 19.x</option><option value="20">SFOS 20.x</option>
              <option value="21">SFOS 21.x</option><option value="22">SFOS 22.x</option>
            </SelectInput>
          </Field>
        </div>
        {fleetLoading ? <div className="px-3 pb-3"><LoadingState label="Carregando frota..." /></div> : null}
        {!fleetLoading && firewalls.length === 0 ? (
          <div className="px-3 pb-3"><EmptyState title="Frota vazia" detail="Cadastre firewalls antes de consultar módulos Sophos." /></div>
        ) : null}
        {firewalls.length > 0 ? (
          <div className="grid gap-px border-t border-border bg-border sm:grid-cols-2 xl:grid-cols-4">
            {visibleFirewalls.map((firewall) => (
              <label key={firewall.id} className="flex min-w-0 cursor-pointer items-start gap-2.5 bg-surface px-3 py-2.5 hover:bg-surface-elevated">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-secondary"
                  checked={selectedFirewallIds.includes(firewall.id)}
                  onChange={() => toggleFirewall(firewall.id)}
                  aria-label={"Selecionar " + firewall.name}
                />
                <span className="min-w-0 flex-1">
                  <span className="flex items-start justify-between gap-2">
                    <span className="truncate text-xs font-semibold">{firewall.name}</span>
                    <StatusBadge status={firewall.connectivity_status} />
                  </span>
                  <span className="mt-1 block truncate font-mono text-[9px] text-on-surface-subtle">
                    {familyOf(firewall) ? "SFOS " + familyOf(firewall) + ".x" : "Versão não detectada"} · {firewall.has_credentials ? "cofre ok" : "sem credenciais"}
                  </span>
                </span>
              </label>
            ))}
          </div>
        ) : null}
      </Panel>

      <div className="grid items-start gap-5 2xl:grid-cols-[minmax(0,1.2fr)_minmax(360px,0.8fr)]">
        <div className="space-y-5">
          <Panel>
            <PanelHeading
              eyebrow="Leitura ao vivo"
              title={definition.entityName}
              detail={inspection ? inspection.firewall_name + " · API " + (inspection.api_version_used || "—") + " · " + inspection.count + " entidade(s)" : "Selecione um firewall e consulte a XML API"}
              action={<Button variant="secondary" className="min-h-8 px-2 text-xs" onClick={runInspection} disabled={!inspectFirewallId || inspectionLoading}>
                <ScanSearch size={13} aria-hidden="true" /> {inspectionLoading ? "Consultando..." : "Atualizar leitura"}
              </Button>}
            />
            <div className="grid gap-3 border-b border-border p-3 sm:grid-cols-[minmax(180px,1fr)_200px]">
              <Field label="Buscar entidade">
                <TextInput value={searchInput} onChange={(event) => setSearchInput(event.target.value)} placeholder="Nome, descrição ou FQDN" />
              </Field>
              {module === "hosts" ? (
                <Field label="Tipo de host">
                  <SelectInput value={hostKind} onChange={(event) => setHostKind(event.target.value)}>
                    <option value="all">Todos</option><option value="IPHost">IPHost</option>
                    <option value="FQDNHost">FQDNHost</option><option value="IPHostGroup">IPHostGroup</option>
                  </SelectInput>
                </Field>
              ) : null}
              {module === "users" ? (
                <Field label="Tipo de usuário">
                  <SelectInput value={userType} onChange={(event) => setUserType(event.target.value)}>
                    <option value="">Todos</option><option value="Administrator">Administradores</option><option value="User">Usuários</option>
                  </SelectInput>
                </Field>
              ) : null}
            </div>
            {inspectionError ? <div className="m-3"><InlineMessage tone="error">{inspectionError}</InlineMessage></div> : null}
            {inspectionLoading ? <div className="p-3"><LoadingState label="Consultando XML API..." /></div> : null}
            {!inspectionLoading && !inspectionError && !inspection ? (
              <div className="p-3"><EmptyState title="Consulta ainda não executada" detail="Escolha um firewall e atualize a leitura para listar as entidades." /></div>
            ) : null}
            {!inspectionLoading && inspection && entities.length === 0 ? (
              <div className="p-3"><EmptyState title="Nenhuma entidade encontrada" detail="Ajuste os filtros ou verifique a resposta do appliance." /></div>
            ) : null}
            {!inspectionLoading && entities.length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px] border-collapse text-left">
                  <thead>
                    <tr className="bg-surface-elevated font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
                      <th className="px-3 py-2 font-medium">{module === "users" ? "Alvo" : "Ação"}</th>
                      {columns.map((column) => <th key={column} className="px-3 py-2 font-medium">{column.replaceAll("_", " ")}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {entities.map((entity, index) => {
                      const name = entityName(entity, module);
                      const selected = selectedNames.includes(name);
                      return (
                        <tr key={name + "-" + index} className={["border-t border-border", selected ? "bg-secondary/10" : "hover:bg-surface-elevated/40"].join(" ")}>
                          <td className="px-3 py-2">
                            {module === "users" ? (
                              <input type="checkbox" checked={selected} onChange={() => selectEntity(entity)} aria-label={"Selecionar " + name} className="accent-secondary" />
                            ) : (
                              <Button variant={selected ? "primary" : "quiet"} className="min-h-7 px-2 text-[10px]" onClick={() => selectEntity(entity)}>
                                {selected ? "Selecionado" : "Usar"}
                              </Button>
                            )}
                          </td>
                          {columns.map((column) => (
                            <td key={column} className="max-w-[220px] px-3 py-2 text-xs text-on-surface-muted" title={displayValue(entity[column])}>
                              <span className={["block truncate", ["username", "name", "ip_address"].includes(column) ? "font-mono text-on-surface" : ""].join(" ")}>
                                {displayValue(entity[column])}
                              </span>
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : null}
            {module === "users" ? (
              <div className="border-t border-border px-3 py-2 font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
                Dados de senha e hash não são retornados pelo backend.
              </div>
            ) : null}
          </Panel>

          {activeJob ? (
            <Panel>
              <PanelHeading
                eyebrow={"Job #" + activeJob.id + (activeJob.dry_run ? " · dry-run" : " · aplicação")}
                title={formatOperation(activeJob.operation) + " · " + formatModule(activeJob.module)}
                detail={"Iniciado " + formatDateTime(activeJob.created_at) + " · " + (activeJob.items?.length || 0) + "/" + (activeJob.total_items || activeJob.items?.length || 0) + " hosts"}
                action={<StatusBadge status={activeJob.status} />}
              />
              {streamError ? <div className="m-3"><InlineMessage tone="warning">{streamError}</InlineMessage></div> : null}
              <div className="divide-y divide-border">
                {(activeJob.items || []).map((item) => (
                  <article key={item.id} className="grid gap-3 px-4 py-3 lg:grid-cols-[minmax(180px,0.7fr)_140px_minmax(0,1.3fr)]">
                    <div className="min-w-0">
                      <p className="truncate text-xs font-semibold">{item.firewall_name}</p>
                      <p className="mt-1 font-mono text-[9px] text-on-surface-subtle">
                        API {item.api_version_used || "—"} · resposta {item.response_code || "—"}
                      </p>
                    </div>
                    <div><StatusBadge status={item.status} /></div>
                    <div className="min-w-0">
                      <p className="text-xs text-on-surface-muted">{item.message || "Aguardando resultado..."}</p>
                      {item.diff_summary ? (
                        <details className="mt-2">
                          <summary className="flex cursor-pointer items-center gap-1 font-mono text-[9px] uppercase tracking-wide text-secondary">
                            <ChevronDown size={12} aria-hidden="true" /> Ver diff
                          </summary>
                          <pre className="mt-2 max-h-64 overflow-auto border border-border bg-surface-sunken p-3 font-mono text-[10px] leading-relaxed text-on-surface-muted">
                            {typeof item.diff_summary === "string" ? item.diff_summary : JSON.stringify(item.diff_summary, null, 2)}
                          </pre>
                        </details>
                      ) : null}
                    </div>
                  </article>
                ))}
                {activeJob.items?.length === 0 ? <div className="p-4"><LoadingState label="Aguardando eventos por firewall..." /></div> : null}
              </div>
            </Panel>
          ) : null}

          {canApply && activeJob ? (
            <Panel className="border-warning/50">
              <PanelHeading
                eyebrow="Simulação concluída"
                title="Revisão antes de aplicar"
                detail={passingDryRunItems.length + " firewall(s) passaram no dry-run; somente esses receberão a aplicação."}
              />
              <div className="space-y-3 p-4">
                <p className="text-xs leading-relaxed text-on-surface-muted">
                  Confira o diff por host acima. Firewalls offline ou com erro ficam fora da aplicação; cada host alterado receberá um snapshot antes do Set.
                </p>
                {!confirmApply ? (
                  <Button variant="primary" onClick={() => setConfirmApply(true)}>
                    Revisar aplicação em {passingDryRunItems.length} host(s)
                  </Button>
                ) : (
                  <div className="space-y-3 border border-warning/40 bg-warning-surface p-3">
                    <p className="text-sm font-semibold text-warning">Confirme a operação real</p>
                    <label className="flex cursor-pointer items-start gap-2 text-xs text-on-surface">
                      <input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} className="mt-0.5 accent-warning" />
                      Revisei os diffs e autorizo {formatOperation(activeJob.operation).toLowerCase()} em {passingDryRunItems.length} firewall(s).
                    </label>
                    <div className="flex flex-wrap gap-2">
                      <Button variant="quiet" onClick={() => { setConfirmApply(false); setAcknowledged(false); }}>Voltar ao diff</Button>
                      <Button variant="danger" onClick={applyDryRun} disabled={!acknowledged || working}>
                        {working ? "Enfileirando..." : "Confirmar e aplicar"}
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            </Panel>
          ) : null}
        </div>

        <Panel>
          <PanelHeading
            eyebrow="Operação segura"
            title="Preparar alteração"
            detail={selectedFirewallIds.length + " firewall(s) selecionado(s)"}
          />
          <ModuleActionForm
            key={module + "-" + String(selectedEntity?.name || selectedEntity?.username || "new")}
            module={module}
            selectedNames={selectedNames}
            selectedEntity={selectedEntity}
            profileNames={profileNames}
            canOperate={writable}
            busy={working}
            onDryRun={submitDryRun}
          />
          <div className="border-t border-border bg-surface-sunken px-4 py-3">
            <p className="font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
              {activeJobId ? "Acompanhando job #" + activeJobId + " por SSE" : "Sem job ativo"}
            </p>
            <p className="mt-1 text-[10px] leading-relaxed text-on-surface-subtle">
              O dry-run calcula o diff sem gravar. A aplicação só fica disponível após a simulação terminar.
            </p>
          </div>
        </Panel>
      </div>
    </>
  );
}
