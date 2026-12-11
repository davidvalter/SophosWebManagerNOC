"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { Import, Pencil, Plus, RefreshCw, ScanSearch, Save, X } from "lucide-react";
import { canOperate, useAuth } from "@/components/auth-provider";
import { Button, EmptyState, Field, InlineMessage, LoadingState, PageHeader, Panel, PanelHeading, SelectInput, StatusBadge, TextInput, Textarea } from "@/components/ui";
import { firewallsApi } from "@/lib/api";
import { formatDateTime, getErrorMessage } from "@/lib/format";
import type { Firewall } from "@/types/api";

interface FirewallDraft {
  name: string;
  group_name: string;
  candidate_ips: string;
  api_port: string;
  username: string;
  password: string;
}

const emptyDraft: FirewallDraft = {
  name: "",
  group_name: "",
  candidate_ips: "",
  api_port: "7777",
  username: "",
  password: "",
};

function draftFromFirewall(firewall: Firewall): FirewallDraft {
  return {
    name: firewall.name,
    group_name: firewall.group_name || "",
    candidate_ips: firewall.candidate_ips.join("\n"),
    api_port: String(firewall.api_port),
    username: "",
    password: "",
  };
}

export default function FirewallsPage() {
  const { operator } = useAuth();
  const writable = canOperate(operator?.role);
  const [firewalls, setFirewalls] = useState<Firewall[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [probingId, setProbingId] = useState<number | null>(null);
  const [importing, setImporting] = useState(false);
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Firewall | null>(null);
  const [draft, setDraft] = useState<FirewallDraft>(emptyDraft);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [familyFilter, setFamilyFilter] = useState("ALL");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setError(null);
    try {
      setFirewalls(await firewallsApi.list());
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const filteredFirewalls = useMemo(() => {
    const search = query.trim().toLowerCase();
    return firewalls.filter((firewall) => {
      const matchesSearch =
        !search ||
        firewall.name.toLowerCase().includes(search) ||
        firewall.candidate_ips.some((ip) => ip.toLowerCase().includes(search)) ||
        (firewall.group_name || "").toLowerCase().includes(search);
      const matchesStatus =
        statusFilter === "ALL" || firewall.connectivity_status === statusFilter;
      const family = firewall.sfos_version?.match(/\d{2}/)?.[0] || "";
      const matchesFamily = familyFilter === "ALL" || family === familyFilter;
      return matchesSearch && matchesStatus && matchesFamily;
    });
  }, [firewalls, query, statusFilter, familyFilter]);

  function beginCreate() {
    setEditing(null);
    setDraft(emptyDraft);
    setShowForm(true);
    setError(null);
    setNotice(null);
  }

  function beginEdit(firewall: Firewall) {
    setEditing(firewall);
    setDraft(draftFromFirewall(firewall));
    setShowForm(true);
    setError(null);
    setNotice(null);
  }

  function closeForm() {
    setShowForm(false);
    setEditing(null);
    setDraft(emptyDraft);
  }

  async function saveFirewall(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setNotice(null);
    const candidateIps = draft.candidate_ips
      .split(/[\n,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    const port = Number(draft.api_port);
    if (candidateIps.length === 0) {
      setError("Informe ao menos um IP ou hostname.");
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      setError("A porta deve estar entre 1 e 65535.");
      return;
    }
    if (editing && Boolean(draft.username.trim()) !== Boolean(draft.password)) {
      setError("Para atualizar as credenciais, informe usuário e senha juntos.");
      return;
    }

    setSaving(true);
    try {
      if (editing) {
        await firewallsApi.update(editing.id, {
          name: draft.name.trim(),
          group_name: draft.group_name.trim() || null,
          candidate_ips: candidateIps,
          api_port: port,
          ...(draft.username.trim() ? { username: draft.username.trim(), password: draft.password } : {}),
        });
        setNotice("Firewall atualizado. As credenciais só foram alteradas se você preencheu os dois campos do cofre.");
      } else {
        if (!draft.username.trim() || !draft.password) {
          setError("Cadastre as credenciais individuais do firewall.");
          setSaving(false);
          return;
        }
        await firewallsApi.create({
          name: draft.name.trim(),
          group_name: draft.group_name.trim() || undefined,
          candidate_ips: candidateIps,
          api_port: port,
          username: draft.username.trim(),
          password: draft.password,
        });
        setNotice("Firewall cadastrado e credenciais enviadas ao cofre.");
      }
      setShowForm(false);
      setDraft(emptyDraft);
      setEditing(null);
      await refresh();
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setSaving(false);
    }
  }

  async function importInventory() {
    setImporting(true);
    setNotice(null);
    setError(null);
    try {
      const result = await firewallsApi.importAnsible();
      setNotice(
        "Importação concluída: " +
          result.imported_count +
          " novos, " +
          result.updated_count +
          " atualizados, " +
          result.skipped_count +
          " ignorados. Cadastre credenciais individuais para sondar os hosts."
      );
      await refresh();
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setImporting(false);
    }
  }

  async function probeOne(firewall: Firewall) {
    setProbingId(firewall.id);
    setError(null);
    setNotice(null);
    try {
      const result = await firewallsApi.probeOne(firewall.id);
      setNotice(firewall.name + ": " + result.connectivity_status + (result.api_version ? " · API " + result.api_version : ""));
      await refresh();
    } catch (cause) {
      setError(getErrorMessage(cause));
    } finally {
      setProbingId(null);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Frota · inventário"
        title="Firewalls"
        description="Cadastre appliances, proteja credenciais individuais no cofre e atualize versões por sondagem."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => void refresh()} disabled={loading}>
              <RefreshCw size={14} aria-hidden="true" /> Atualizar
            </Button>
            <Button variant="secondary" onClick={importInventory} disabled={!writable || importing}>
              <Import size={14} aria-hidden="true" />
              {importing ? "Importando..." : "Importar Ansible"}
            </Button>
            <Button variant="primary" onClick={beginCreate} disabled={!writable}>
              <Plus size={15} aria-hidden="true" /> Novo firewall
            </Button>
          </div>
        }
      />

      {!writable ? (
        <div className="mb-4"><InlineMessage tone="info">Seu perfil tem acesso de consulta. Alterações e sondagens exigem papel admin ou operator.</InlineMessage></div>
      ) : null}
      {error ? <div className="mb-4"><InlineMessage tone="error">{error}</InlineMessage></div> : null}
      {notice ? <div className="mb-4"><InlineMessage tone="success">{notice}</InlineMessage></div> : null}

      {showForm ? (
        <Panel className="mb-5">
          <PanelHeading
            eyebrow={editing ? "Editar cadastro" : "Novo cadastro"}
            title={editing ? editing.name : "Adicionar firewall à frota"}
            detail="As credenciais são criptografadas antes de serem armazenadas."
            action={<Button variant="quiet" onClick={closeForm} aria-label="Fechar formulário"><X size={16} /></Button>}
          />
          <form className="grid gap-4 p-4 md:grid-cols-2" onSubmit={saveFirewall}>
            <Field label="Nome do firewall">
              <TextInput required maxLength={120} value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} placeholder="ex.: filial-norte" />
            </Field>
            <Field label="Grupo" hint="Opcional. Use região, unidade ou ambiente.">
              <TextInput maxLength={80} value={draft.group_name} onChange={(event) => setDraft({ ...draft, group_name: event.target.value })} placeholder="ex.: Matriz" />
            </Field>
            <Field label="IPs ou hostnames candidatos" hint="Um por linha. A ordem define o failover.">
              <Textarea required className="min-h-28 font-mono text-xs" value={draft.candidate_ips} onChange={(event) => setDraft({ ...draft, candidate_ips: event.target.value })} placeholder={"10.0.0.1\nfw-backup.local"} />
            </Field>
            <div className="grid content-start gap-4">
              <Field label="Porta da XML API">
                <TextInput type="number" required min={1} max={65535} value={draft.api_port} onChange={(event) => setDraft({ ...draft, api_port: event.target.value })} />
              </Field>
              <Field label="Usuário da API" hint={editing ? "Deixe em branco para manter o valor atual." : undefined}>
                <TextInput autoComplete="off" value={draft.username} onChange={(event) => setDraft({ ...draft, username: event.target.value })} placeholder="Usuário individual do firewall" required={!editing} />
              </Field>
              <Field label="Senha da API" hint={editing ? "Deixe em branco para manter a credencial atual." : "A senha é armazenada criptografada no cofre."}>
                <TextInput type="password" autoComplete="new-password" value={draft.password} onChange={(event) => setDraft({ ...draft, password: event.target.value })} placeholder={editing ? "Sem alteração" : "Senha individual"} required={!editing} />
              </Field>
            </div>
            <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-3 md:col-span-2">
              <Button type="button" variant="quiet" onClick={closeForm}>Cancelar</Button>
              <Button type="submit" variant="primary" disabled={saving}>
                <Save size={14} aria-hidden="true" /> {saving ? "Salvando..." : editing ? "Salvar alterações" : "Cadastrar firewall"}
              </Button>
            </div>
          </form>
        </Panel>
      ) : null}

      <Panel>
        <PanelHeading
          eyebrow="Inventário local"
          title="Dispositivos cadastrados"
          detail={loading ? "Consultando API..." : filteredFirewalls.length + " de " + firewalls.length + " firewalls"}
          action={<span className="font-mono text-[10px] uppercase tracking-wide text-on-surface-subtle">TLS · API 7777</span>}
        />
        <div className="grid gap-3 border-b border-border p-3 sm:grid-cols-[minmax(220px,1fr)_180px_180px]">
          <Field label="Buscar">
            <TextInput value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Nome, IP ou grupo" />
          </Field>
          <Field label="Estado">
            <SelectInput value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
              <option value="ALL">Todos</option>
              <option value="ONLINE">Online</option>
              <option value="OFFLINE">Offline</option>
              <option value="AUTH_FAIL">Falha de autenticação</option>
              <option value="API_OFF">API desativada</option>
              <option value="IP_BLOQUEADO">IP bloqueado</option>
              <option value="API_ERROR">Erro de API</option>
              <option value="UNKNOWN">Desconhecido</option>
            </SelectInput>
          </Field>
          <Field label="Família SFOS">
            <SelectInput value={familyFilter} onChange={(event) => setFamilyFilter(event.target.value)}>
              <option value="ALL">Todas as versões</option>
              <option value="19">SFOS 19.x</option>
              <option value="20">SFOS 20.x</option>
              <option value="21">SFOS 21.x</option>
              <option value="22">SFOS 22.x</option>
            </SelectInput>
          </Field>
        </div>
        {loading ? <div className="p-4"><LoadingState label="Carregando inventário..." /></div> : null}
        {!loading && filteredFirewalls.length === 0 ? (
          <div className="p-4">
            <EmptyState
              title={firewalls.length === 0 ? "Nenhum firewall cadastrado" : "Nenhum resultado para os filtros"}
              detail={firewalls.length === 0 ? "Importe o inventário Ansible ou cadastre o primeiro appliance." : "Ajuste os filtros ou a busca para localizar um firewall."}
              action={firewalls.length === 0 && writable ? <Button variant="primary" onClick={importInventory} disabled={importing}><Import size={14} /> Importar inventário Ansible</Button> : undefined}
            />
          </div>
        ) : null}
        {filteredFirewalls.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] border-collapse text-left">
              <thead>
                <tr className="bg-surface-elevated font-mono text-[9px] uppercase tracking-[0.1em] text-on-surface-subtle">
                  <th className="px-4 py-2.5 font-medium">Firewall</th>
                  <th className="px-3 py-2.5 font-medium">IPs candidatos</th>
                  <th className="px-3 py-2.5 font-medium">SFOS / API</th>
                  <th className="px-3 py-2.5 font-medium">Estado</th>
                  <th className="px-3 py-2.5 font-medium">Cofre</th>
                  <th className="px-3 py-2.5 font-medium">Último contato</th>
                  <th className="px-3 py-2.5 text-right font-medium">Ações</th>
                </tr>
              </thead>
              <tbody>
                {filteredFirewalls.map((firewall) => (
                  <tr key={firewall.id} className="border-t border-border hover:bg-surface-elevated/40">
                    <td className="px-4 py-3">
                      <p className="text-sm font-semibold">{firewall.name}</p>
                      <p className="mt-0.5 text-[10px] text-on-surface-subtle">{firewall.group_name || "Sem grupo"} · porta {firewall.api_port}</p>
                    </td>
                    <td className="px-3 py-3 font-mono text-[10px] text-on-surface-muted">
                      {firewall.candidate_ips.map((ip) => <span className="mr-1 inline-block" key={ip}>{ip}</span>)}
                      {firewall.active_ip ? <p className="mt-1 text-success">ativo: {firewall.active_ip}</p> : null}
                    </td>
                    <td className="px-3 py-3">
                      <span className="block text-xs">{firewall.sfos_version || "—"}</span>
                      <span className="font-mono text-[10px] text-on-surface-subtle">{firewall.api_version || "API —"}</span>
                    </td>
                    <td className="px-3 py-3"><StatusBadge status={firewall.connectivity_status} /></td>
                    <td className="px-3 py-3">
                      <span className={firewall.has_credentials ? "text-xs text-success" : "text-xs text-warning"}>
                        {firewall.has_credentials ? "Configurado" : "Pendente"}
                      </span>
                    </td>
                    <td className="px-3 py-3 font-mono text-[10px] text-on-surface-subtle">{formatDateTime(firewall.last_seen_at)}</td>
                    <td className="px-3 py-3">
                      <div className="flex justify-end gap-1">
                        <Button variant="quiet" className="min-h-8 px-2" onClick={() => void probeOne(firewall)} disabled={!writable || probingId === firewall.id} title="Sondar este firewall">
                          <ScanSearch size={14} aria-hidden="true" />
                          <span className="sr-only">Sondar {firewall.name}</span>
                        </Button>
                        <Button variant="quiet" className="min-h-8 px-2" onClick={() => beginEdit(firewall)} disabled={!writable} title="Editar firewall">
                          <Pencil size={14} aria-hidden="true" />
                          <span className="sr-only">Editar {firewall.name}</span>
                        </Button>
                      </div>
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
