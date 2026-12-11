export function formatDateTime(value: string | null | undefined) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat("pt-BR", {
    dateStyle: "short",
    timeStyle: "medium",
  }).format(date);
}

export function formatModule(module: string) {
  const labels: Record<string, string> = {
    "access-profiles": "Perfis de acesso",
    access_profiles: "Perfis de acesso",
    users: "Usuários",
    hosts: "Hosts",
    "firewall-rules": "Regras de firewall",
    firewall_rules: "Regras de firewall",
  };
  return labels[module] ?? module;
}

export function formatOperation(operation: string) {
  const labels: Record<string, string> = {
    create: "Criar",
    update: "Atualizar",
    delete: "Remover",
    toggle: "Alternar estado",
    assign_profile: "Atribuir perfil",
    apply_template: "Aplicar modelo",
  };
  return labels[operation] ?? operation;
}

export function getErrorMessage(error: unknown) {
  if (
    typeof error === "object" &&
    error !== null &&
    "detail" in error &&
    typeof error.detail === "string"
  ) {
    return error.detail;
  }
  if (error instanceof Error) return error.message;
  return "Ocorreu um erro inesperado.";
}
