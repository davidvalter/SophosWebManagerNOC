"use client";

import { useState, type FormEvent } from "react";
import { ScanSearch } from "lucide-react";
import { Button, Field, InlineMessage, SelectInput, Textarea, TextInput } from "@/components/ui";
import type { SophosModule } from "@/types/api";

type DraftValues = Record<string, string>;

interface ModuleActionFormProps {
  module: SophosModule;
  selectedNames: string[];
  selectedEntity?: Record<string, unknown>;
  profileNames: string[];
  canOperate: boolean;
  busy: boolean;
  onDryRun: (operation: string, payload: Record<string, unknown>) => void;
}

const moduleOperations: Record<SophosModule, { value: string; label: string }[]> = {
  "access-profiles": [
    { value: "create", label: "Criar perfil" },
    { value: "update", label: "Atualizar perfil" },
    { value: "apply_template", label: "Aplicar modelo Opty Admin" },
    { value: "delete", label: "Remover perfil" },
  ],
  users: [{ value: "assign_profile", label: "Atribuir perfil aos usuários selecionados" }],
  hosts: [
    { value: "create", label: "Criar host" },
    { value: "update", label: "Atualizar host" },
    { value: "delete", label: "Remover host" },
  ],
  "firewall-rules": [
    { value: "create", label: "Criar regra" },
    { value: "update", label: "Atualizar regra" },
    { value: "toggle", label: "Habilitar / desabilitar" },
    { value: "delete", label: "Remover regra" },
  ],
};

const operationDefaults: Record<SophosModule, string> = {
  "access-profiles": "create",
  users: "assign_profile",
  hosts: "create",
  "firewall-rules": "create",
};

function valueAsText(value: unknown) {
  if (Array.isArray(value)) return value.map((item) => String(item)).join(", ");
  if (value === null || value === undefined) return "";
  if (typeof value === "object") return JSON.stringify(value) ?? "";
  return String(value);
}

function parseList(value: string) {
  return value.split(/[\n,;]+/).map((item) => item.trim()).filter(Boolean);
}

export function ModuleActionForm({
  module,
  selectedNames,
  selectedEntity,
  profileNames,
  canOperate,
  busy,
  onDryRun,
}: ModuleActionFormProps) {
  const [operation, setOperation] = useState(operationDefaults[module]);
  const [draft, setDraft] = useState<DraftValues>({});
  const [formError, setFormError] = useState<string | null>(null);

  function read(key: string, fallback = "") {
    if (Object.prototype.hasOwnProperty.call(draft, key)) return draft[key];
    return valueAsText(selectedEntity?.[key]) || fallback;
  }

  function write(key: string, value: string) {
    setDraft((current) => ({ ...current, [key]: value }));
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    const payload: Record<string, unknown> = {};

    if (module === "users") {
      if (selectedNames.length === 0) {
        setFormError("Selecione um ou mais usuários na lista para continuar.");
        return;
      }
      const profileName = read("profile_name");
      if (!profileName) {
        setFormError("Escolha o perfil de acesso que será atribuído.");
        return;
      }
      payload.target_usernames = selectedNames;
      payload.profile_name = profileName;
    }

    if (module === "access-profiles") {
      const name = read("name");
      if (operation !== "apply_template" && !name) {
        setFormError("Informe o nome do perfil de acesso.");
        return;
      }
      if (name) payload.name = name;
      if (operation === "apply_template") payload.preset = "opty_admin";
      const description = read("description");
      if (description) payload.description = description;
      const rawPermissions = read("permissions_json");
      if (rawPermissions.trim()) {
        try {
          const parsed: unknown = JSON.parse(rawPermissions);
          if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
            throw new Error("O conteúdo precisa ser um objeto JSON.");
          }
          payload.permissions = parsed;
        } catch (cause) {
          setFormError(cause instanceof Error ? cause.message : "JSON de permissões inválido.");
          return;
        }
      }
    }

    if (module === "hosts") {
      const kind = read("kind", "IPHost") || "IPHost";
      const name = read("name");
      if (!name) {
        setFormError("Informe o nome do host.");
        return;
      }
      payload.kind = kind;
      payload.name = name;
      if (operation !== "delete") {
        payload.ip_family = read("ip_family", "IPv4") || "IPv4";
        if (kind === "IPHost") {
          payload.host_type = read("host_type", "IP") || "IP";
          if (read("ip_address")) payload.ip_address = read("ip_address");
          if (read("subnet")) payload.subnet = read("subnet");
          if (read("start_ip")) payload.start_ip = read("start_ip");
          if (read("end_ip")) payload.end_ip = read("end_ip");
          if (read("list_of_ip_addresses")) payload.list_of_ip_addresses = parseList(read("list_of_ip_addresses"));
        } else if (kind === "FQDNHost") {
          if (read("fqdn")) payload.fqdn = read("fqdn");
        } else {
          payload.description = read("description");
          payload.members = parseList(read("members"));
        }
      }
    }

    if (module === "firewall-rules") {
      const name = read("name");
      if (!name) {
        setFormError("Informe o nome da regra.");
        return;
      }
      payload.name = name;
      if (operation === "toggle") {
        const currentStatus = valueAsText(selectedEntity?.status);
        const toggleDefault = currentStatus === "Enable" ? "Disable" : "Enable";
        const status = Object.prototype.hasOwnProperty.call(draft, "status")
          ? draft.status
          : toggleDefault;
        payload.status = status;
      } else if (operation !== "delete") {
        payload.description = read("description");
        payload.status = read("status", "Enable") || "Enable";
        payload.ip_family = read("ip_family", "IPv4") || "IPv4";
        payload.position = read("position", "Top") || "Top";
        payload.policy_type = read("policy_type", "Network") || "Network";
        payload.action = read("action", "Accept") || "Accept";
        payload.log_traffic = read("log_traffic", "Disable") || "Disable";
        payload.source_zones = parseList(read("source_zones"));
        payload.destination_zones = parseList(read("destination_zones"));
        payload.source_networks = parseList(read("source_networks"));
        payload.destination_networks = parseList(read("destination_networks"));
        payload.services = parseList(read("services"));
        for (const key of [
          "web_filter",
          "intrusion_prevention",
          "application_control",
          "zero_day_protection",
          "tls_inspection",
          "sdwan_profile",
          "match_identity",
        ]) {
          if (read(key)) payload[key] = read(key);
        }
      }
    }

    onDryRun(operation, payload);
  }

  const destructive = operation === "delete";

  return (
    <form className="space-y-4 p-4" onSubmit={submit}>
      {formError ? <InlineMessage tone="error">{formError}</InlineMessage> : null}
      {selectedEntity ? (
        <div className="border-l-2 border-secondary bg-surface-sunken px-3 py-2">
          <p className="font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">Registro selecionado</p>
          <p className="mt-1 truncate text-xs font-semibold text-on-surface">
            {valueAsText(selectedEntity.name || selectedEntity.username) || "—"}
          </p>
        </div>
      ) : null}

      <Field label="Operação">
        <SelectInput value={operation} onChange={(event) => setOperation(event.target.value)}>
          {moduleOperations[module].map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </SelectInput>
      </Field>

      {module === "users" ? (
        <>
          <Field label="Perfil de acesso">
            <SelectInput value={read("profile_name")} onChange={(event) => write("profile_name", event.target.value)}>
              <option value="">Selecione o perfil</option>
              {profileNames.map((name) => <option key={name} value={name}>{name}</option>)}
            </SelectInput>
          </Field>
          <p className="text-xs text-on-surface-muted">
            Alvos selecionados: <span className="font-mono text-on-surface">{selectedNames.length}</span>
          </p>
        </>
      ) : null}

      {module === "access-profiles" ? (
        <>
          <Field label="Nome do perfil">
            <TextInput value={read("name")} onChange={(event) => write("name", event.target.value)} placeholder="ex.: Operador de rede" required={operation !== "apply_template"} />
          </Field>
          {operation !== "delete" ? (
            <>
              <Field label="Descrição">
                <TextInput value={read("description")} onChange={(event) => write("description", event.target.value)} placeholder="Resumo das permissões" />
              </Field>
              <Field label="Overrides de permissões (JSON)" hint="Opcional. O modelo de administrador preserva os campos não alterados.">
                <Textarea className="min-h-28 font-mono text-xs" value={read("permissions_json")} onChange={(event) => write("permissions_json", event.target.value)} placeholder={'{\n  "Network": "Read-Write"\n}'} />
              </Field>
            </>
          ) : null}
        </>
      ) : null}

      {module === "hosts" ? (
        <>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Tipo de entidade">
              <SelectInput value={read("kind", "IPHost")} onChange={(event) => write("kind", event.target.value)}>
                <option value="IPHost">IPHost</option>
                <option value="FQDNHost">FQDNHost</option>
                <option value="IPHostGroup">IPHostGroup</option>
              </SelectInput>
            </Field>
            <Field label="Nome do host">
              <TextInput value={read("name")} onChange={(event) => write("name", event.target.value)} required placeholder="ex.: servidor-app" />
            </Field>
          </div>
          {operation !== "delete" ? (
            <>
              <Field label="Família IP">
                <SelectInput value={read("ip_family", "IPv4")} onChange={(event) => write("ip_family", event.target.value)}>
                  <option>IPv4</option><option>IPv6</option>
                </SelectInput>
              </Field>
              {read("kind", "IPHost") === "IPHost" ? (
                <>
                  <Field label="Tipo de endereço">
                    <SelectInput value={read("host_type", "IP")} onChange={(event) => write("host_type", event.target.value)}>
                      <option value="IP">Endereço único</option>
                      <option value="Network">Rede</option>
                      <option value="IPRange">Faixa de IPs</option>
                      <option value="IPList">Lista de IPs</option>
                    </SelectInput>
                  </Field>
                  {read("host_type", "IP") === "IP" || read("host_type", "IP") === "Network" ? (
                    <Field label="Endereço IP"><TextInput value={read("ip_address")} onChange={(event) => write("ip_address", event.target.value)} placeholder="192.0.2.10" /></Field>
                  ) : null}
                  {read("host_type", "IP") === "Network" ? (
                    <Field label="Máscara / subnet"><TextInput value={read("subnet")} onChange={(event) => write("subnet", event.target.value)} placeholder="255.255.255.0" /></Field>
                  ) : null}
                  {read("host_type", "IP") === "IPRange" ? (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <Field label="IP inicial"><TextInput value={read("start_ip")} onChange={(event) => write("start_ip", event.target.value)} /></Field>
                      <Field label="IP final"><TextInput value={read("end_ip")} onChange={(event) => write("end_ip", event.target.value)} /></Field>
                    </div>
                  ) : null}
                  {read("host_type", "IP") === "IPList" ? (
                    <Field label="Lista de IPs" hint="Separe por vírgula ou quebra de linha.">
                      <Textarea value={read("list_of_ip_addresses")} onChange={(event) => write("list_of_ip_addresses", event.target.value)} />
                    </Field>
                  ) : null}
                </>
              ) : null}
              {read("kind", "IPHost") === "FQDNHost" ? (
                <Field label="FQDN"><TextInput value={read("fqdn")} onChange={(event) => write("fqdn", event.target.value)} placeholder="servico.exemplo.com" /></Field>
              ) : null}
              {read("kind", "IPHost") === "IPHostGroup" ? (
                <>
                  <Field label="Descrição"><TextInput value={read("description")} onChange={(event) => write("description", event.target.value)} /></Field>
                  <Field label="Membros" hint="Use os nomes de IPHost/FQDNHost já existentes no firewall.">
                    <Textarea value={read("members")} onChange={(event) => write("members", event.target.value)} placeholder={"servidor-app\nrede-escritorios"} />
                  </Field>
                </>
              ) : null}
            </>
          ) : null}
        </>
      ) : null}

      {module === "firewall-rules" ? (
        <>
          <Field label="Nome da regra">
            <TextInput value={read("name")} onChange={(event) => write("name", event.target.value)} required placeholder="ex.: LAN-para-DNS" />
          </Field>
          {operation === "toggle" ? (
            <Field label="Estado desejado">
              <SelectInput
                value={Object.prototype.hasOwnProperty.call(draft, "status")
                  ? draft.status
                  : valueAsText(selectedEntity?.status) === "Enable" ? "Disable" : "Enable"}
                onChange={(event) => write("status", event.target.value)}
              >
                <option value="Enable">Habilitar</option>
                <option value="Disable">Desabilitar</option>
              </SelectInput>
            </Field>
          ) : null}
          {operation !== "delete" && operation !== "toggle" ? (
            <>
              <Field label="Descrição"><TextInput value={read("description")} onChange={(event) => write("description", event.target.value)} /></Field>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Estado">
                  <SelectInput value={read("status", "Enable")} onChange={(event) => write("status", event.target.value)}>
                    <option value="Enable">Habilitada</option><option value="Disable">Desabilitada</option>
                  </SelectInput>
                </Field>
                <Field label="Família IP">
                  <SelectInput value={read("ip_family", "IPv4")} onChange={(event) => write("ip_family", event.target.value)}>
                    <option>IPv4</option><option>IPv6</option>
                  </SelectInput>
                </Field>
                <Field label="Posição">
                  <SelectInput value={read("position", "Top")} onChange={(event) => write("position", event.target.value)}>
                    <option value="Top">Topo</option><option value="Bottom">Final</option>
                  </SelectInput>
                </Field>
                <Field label="Tipo de política">
                  <SelectInput value={read("policy_type", "Network")} onChange={(event) => write("policy_type", event.target.value)}>
                    <option>Network</option><option>User</option><option>HTTPBased</option>
                  </SelectInput>
                </Field>
                <Field label="Ação">
                  <SelectInput value={read("action", "Accept")} onChange={(event) => write("action", event.target.value)}>
                    <option value="Accept">Permitir</option><option value="Drop">Descartar</option><option value="Reject">Rejeitar</option>
                  </SelectInput>
                </Field>
                <Field label="Registrar tráfego">
                  <SelectInput value={read("log_traffic", "Disable")} onChange={(event) => write("log_traffic", event.target.value)}>
                    <option value="Enable">Habilitado</option><option value="Disable">Desabilitado</option>
                  </SelectInput>
                </Field>
              </div>
              <Field label="Zonas de origem" hint="Nomes separados por vírgula ou linha.">
                <TextInput value={read("source_zones")} onChange={(event) => write("source_zones", event.target.value)} placeholder="LAN, VPN" />
              </Field>
              <Field label="Zonas de destino"><TextInput value={read("destination_zones")} onChange={(event) => write("destination_zones", event.target.value)} placeholder="WAN" /></Field>
              <Field label="Redes de origem"><TextInput value={read("source_networks")} onChange={(event) => write("source_networks", event.target.value)} placeholder="Rede-usuarios" /></Field>
              <Field label="Redes de destino"><TextInput value={read("destination_networks")} onChange={(event) => write("destination_networks", event.target.value)} placeholder="Servidor-DNS" /></Field>
              <Field label="Serviços"><TextInput value={read("services")} onChange={(event) => write("services", event.target.value)} placeholder="DNS, HTTPS" /></Field>
              <details className="border border-border bg-surface-sunken p-3">
                <summary className="cursor-pointer text-xs font-semibold text-on-surface">Recursos avançados da política</summary>
                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  <Field label="Web filter"><TextInput value={read("web_filter")} onChange={(event) => write("web_filter", event.target.value)} /></Field>
                  <Field label="Intrusion prevention"><TextInput value={read("intrusion_prevention")} onChange={(event) => write("intrusion_prevention", event.target.value)} /></Field>
                  <Field label="Application control"><TextInput value={read("application_control")} onChange={(event) => write("application_control", event.target.value)} /></Field>
                  <Field label="Zero-day protection"><TextInput value={read("zero_day_protection")} onChange={(event) => write("zero_day_protection", event.target.value)} /></Field>
                  <Field label="TLS inspection"><TextInput value={read("tls_inspection")} onChange={(event) => write("tls_inspection", event.target.value)} /></Field>
                  <Field label="SD-WAN profile"><TextInput value={read("sdwan_profile")} onChange={(event) => write("sdwan_profile", event.target.value)} /></Field>
                  <Field label="Match identity" className="sm:col-span-2"><TextInput value={read("match_identity")} onChange={(event) => write("match_identity", event.target.value)} /></Field>
                </div>
              </details>
            </>
          ) : null}
        </>
      ) : null}

      {destructive ? (
        <InlineMessage tone="warning">A remoção será enviada somente depois do dry-run e da confirmação explícita.</InlineMessage>
      ) : null}
      {!canOperate ? (
        <InlineMessage tone="info">Seu papel permite consultar dados, mas não iniciar operações.</InlineMessage>
      ) : null}
      <div className="border-t border-border pt-3">
        <Button type="submit" variant="warning" className="w-full" disabled={!canOperate || busy}>
          <ScanSearch size={15} aria-hidden="true" />
          {busy ? "Preparando simulação..." : "Simular Dry-Run"}
        </Button>
        <p className="mt-2 text-center font-mono text-[9px] uppercase tracking-wide text-on-surface-subtle">
          Nenhuma alteração é aplicada nesta etapa
        </p>
      </div>
    </form>
  );
}
