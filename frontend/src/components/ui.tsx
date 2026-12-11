import type {
  ButtonHTMLAttributes,
  InputHTMLAttributes,
  ReactNode,
  SelectHTMLAttributes,
  TextareaHTMLAttributes,
} from "react";

type ButtonVariant = "primary" | "secondary" | "quiet" | "danger" | "warning";

const buttonStyles: Record<ButtonVariant, string> = {
  primary: "border-primary bg-primary text-on-primary hover:bg-primary-hover",
  secondary: "border-border-strong bg-surface-elevated text-on-surface hover:border-secondary",
  quiet: "border-transparent bg-transparent text-on-surface-muted hover:bg-surface-elevated hover:text-on-surface",
  danger: "border-error/50 bg-error-surface text-error hover:border-error",
  warning: "border-warning/50 bg-warning-surface text-warning hover:border-warning",
};

export function Button({
  variant = "secondary",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant }) {
  return (
    <button
      className={[
        "inline-flex min-h-9 items-center justify-center gap-2 border px-3 py-2 text-sm font-semibold transition-colors",
        "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary",
        "disabled:cursor-not-allowed disabled:opacity-45",
        buttonStyles[variant],
        className,
      ].join(" ")}
      {...props}
    />
  );
}

export function Panel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={["border border-border bg-surface", className].join(" ")}>
      {children}
    </section>
  );
}

export function PanelHeading({
  eyebrow,
  title,
  detail,
  action,
}: {
  eyebrow?: string;
  title: string;
  detail?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-4 py-3">
      <div>
        {eyebrow ? (
          <p className="mb-1 font-mono text-[10px] uppercase tracking-[0.12em] text-on-surface-subtle">
            {eyebrow}
          </p>
        ) : null}
        <h2 className="text-sm font-semibold text-on-surface">{title}</h2>
        {detail ? <p className="mt-1 text-xs text-on-surface-muted">{detail}</p> : null}
      </div>
      {action}
    </div>
  );
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description: string;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-4 border-b border-border pb-4">
      <div>
        <p className="mb-2 font-mono text-[10px] uppercase tracking-[0.14em] text-secondary">
          {eyebrow}
        </p>
        <h1 className="text-2xl font-semibold tracking-tight text-on-surface sm:text-[28px]">
          {title}
        </h1>
        <p className="mt-1 max-w-2xl text-sm text-on-surface-muted">{description}</p>
      </div>
      {actions}
    </header>
  );
}

export function Field({
  label,
  hint,
  className = "",
  children,
}: {
  label: string;
  hint?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <label className={["block min-w-0", className].join(" ")}>
      <span className="mb-1.5 block text-xs font-semibold text-on-surface">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] text-on-surface-subtle">{hint}</span> : null}
    </label>
  );
}

const controlStyles =
  "w-full border border-border-strong bg-surface-sunken px-3 py-2 text-sm text-on-surface outline-none transition-colors placeholder:text-on-surface-subtle focus:border-secondary focus:ring-1 focus:ring-secondary/30 disabled:opacity-50";

export function TextInput({
  className = "",
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={[controlStyles, className].join(" ")} {...props} />;
}

export function SelectInput({
  className = "",
  children,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={[controlStyles, className].join(" ")} {...props}>
      {children}
    </select>
  );
}

export function Textarea({
  className = "",
  ...props
}: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={[controlStyles, "min-h-24 resize-y", className].join(" ")} {...props} />;
}

const statusLabels: Record<string, string> = {
  ONLINE: "Online",
  OFFLINE: "Offline",
  AUTH_FAIL: "Falha de autenticação",
  API_OFF: "API desativada",
  IP_BLOQUEADO: "IP bloqueado",
  API_ERROR: "Erro de API",
  UNKNOWN: "Desconhecido",
  pending: "Na fila",
  running: "Executando",
  completed: "Concluído",
  dry_run_completed: "Simulação concluída",
  partial_success: "Parcial",
  failed: "Falhou",
  success: "Aplicado",
  dry_run: "Simulado",
  skipped_offline: "Ignorado: offline",
  rolled_back: "Revertido",
};

const statusColors: Record<string, string> = {
  ONLINE: "border-success/40 bg-success-surface text-success",
  success: "border-success/40 bg-success-surface text-success",
  completed: "border-success/40 bg-success-surface text-success",
  dry_run: "border-warning/40 bg-warning-surface text-warning",
  dry_run_completed: "border-warning/40 bg-warning-surface text-warning",
  running: "border-secondary/40 bg-secondary/10 text-secondary",
  pending: "border-border-strong bg-surface-elevated text-on-surface-muted",
  partial_success: "border-warning/40 bg-warning-surface text-warning",
  OFFLINE: "border-error/40 bg-error-surface text-error",
  failed: "border-error/40 bg-error-surface text-error",
  AUTH_FAIL: "border-error/40 bg-error-surface text-error",
  API_OFF: "border-warning/40 bg-warning-surface text-warning",
  IP_BLOQUEADO: "border-error/40 bg-error-surface text-error",
  API_ERROR: "border-error/40 bg-error-surface text-error",
  skipped_offline: "border-error/40 bg-error-surface text-error",
  rolled_back: "border-secondary/40 bg-secondary/10 text-secondary",
};

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const value = status || "UNKNOWN";
  const style =
    statusColors[value] ??
    "border-border bg-surface-sunken text-on-surface-muted";
  return (
    <span
      className={[
        "inline-flex max-w-full items-center gap-1.5 border px-2 py-1 font-mono text-[10px] uppercase tracking-wide",
        style,
      ].join(" ")}
      title={statusLabels[value] ?? value}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-current" aria-hidden="true" />
      <span className="truncate">{statusLabels[value] ?? value}</span>
    </span>
  );
}

export function InlineMessage({
  tone = "info",
  children,
}: {
  tone?: "info" | "error" | "success" | "warning";
  children: ReactNode;
}) {
  const styles = {
    info: "border-secondary/40 bg-secondary/10 text-on-surface",
    error: "border-error/50 bg-error-surface text-error",
    success: "border-success/40 bg-success-surface text-success",
    warning: "border-warning/40 bg-warning-surface text-warning",
  };
  return (
    <div className={["border px-3 py-2 text-sm", styles[tone]].join(" ")} role="status">
      {children}
    </div>
  );
}

export function LoadingState({ label = "Carregando dados..." }: { label?: string }) {
  return (
    <div className="space-y-2 py-4" aria-label={label} role="status">
      <div className="h-8 animate-pulse border border-border bg-surface-elevated" />
      <div className="h-12 animate-pulse border border-border bg-surface-elevated" />
      <div className="h-12 animate-pulse border border-border bg-surface-elevated" />
      <span className="sr-only">{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  detail,
  action,
}: {
  title: string;
  detail: string;
  action?: ReactNode;
}) {
  return (
    <div className="grid min-h-36 place-items-center border border-dashed border-border-strong px-5 py-8 text-center">
      <div className="max-w-md">
        <h3 className="text-sm font-semibold text-on-surface">{title}</h3>
        <p className="mt-1 text-xs leading-relaxed text-on-surface-muted">{detail}</p>
        {action ? <div className="mt-4">{action}</div> : null}
      </div>
    </div>
  );
}
