import type {
  AuditLog,
  CreateFirewallRequest,
  CreateJobRequest,
  CreateJobResponse,
  Firewall,
  ImportAnsibleResponse,
  InspectOptions,
  InspectResponse,
  Job,
  JobStreamEvent,
  LoginRequest,
  LoginResponse,
  Operator,
  ProbeFirewallResult,
  ProbeRequest,
  ProbeResponse,
  RollbackResponse,
  SophosModule,
  UpdateFirewallRequest,
} from "@/types/api";

export const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"
).replace(/\/+$/, "");

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly data?: unknown;

  constructor(status: number, detail: string, data?: unknown) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
    this.data = data;
  }
}

interface RequestOptions extends Omit<RequestInit, "body"> {
  body?: unknown;
  token?: string;
}

async function parseErrorPayload(res: Response): Promise<{ detail: string; data?: unknown }> {
  const fallback = `Erro HTTP ${res.status} (${res.statusText || "Falha na requisição"})`;
  const contentType = res.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    const text = await res.text().catch(() => "");
    return { detail: text || fallback };
  }

  try {
    const data = (await res.json()) as { detail?: unknown; message?: unknown };
    if (typeof data.detail === "string" && data.detail.length > 0) {
      return { detail: data.detail, data };
    }
    if (typeof data.message === "string" && data.message.length > 0) {
      return { detail: data.message, data };
    }
    if (Array.isArray(data.detail)) {
      const messages = data.detail
        .map((issue) => {
          if (typeof issue === "string") return issue;
          if (
            typeof issue === "object" &&
            issue !== null &&
            "msg" in issue &&
            typeof issue.msg === "string"
          ) {
            return issue.msg;
          }
          return "";
        })
        .filter(Boolean);
      if (messages.length > 0) return { detail: messages.join("; "), data };
    }
    return { detail: fallback, data };
  } catch {
    return { detail: fallback };
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestOptions = {}
): Promise<T> {
  const { body, headers, token, ...rest } = options;
  const resolvedHeaders = new Headers(headers);

  let serializedBody: BodyInit | undefined;
  if (body !== undefined) {
    if (body instanceof FormData) {
      serializedBody = body;
    } else {
      if (!resolvedHeaders.has("Content-Type")) {
        resolvedHeaders.set("Content-Type", "application/json");
      }
      serializedBody = JSON.stringify(body);
    }
  }

  if (token && !resolvedHeaders.has("Authorization")) {
    resolvedHeaders.set("Authorization", `Bearer ${token}`);
  }

  const url = `${API_BASE_URL}${path.startsWith("/") ? path : `/${path}`}`;
  const response = await fetch(url, {
    ...rest,
    headers: resolvedHeaders,
    body: serializedBody,
    credentials: "include",
  });

  if (!response.ok) {
    if (
      response.status === 401 &&
      path !== "/api/auth/login" &&
      typeof window !== "undefined"
    ) {
      window.dispatchEvent(new Event("sophos:auth-expired"));
    }
    const { detail, data } = await parseErrorPayload(response);
    throw new ApiError(response.status, detail, data);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    return (await response.json()) as T;
  }

  return (await response.text()) as T;
}

export const authApi = {
  login(payload: LoginRequest): Promise<LoginResponse> {
    return apiFetch<LoginResponse>("/api/auth/login", {
      method: "POST",
      body: payload,
    });
  },
  logout(): Promise<void> {
    return apiFetch<void>("/api/auth/logout", {
      method: "POST",
    });
  },
  me(token?: string): Promise<Operator> {
    return apiFetch<Operator>("/api/auth/me", {
      method: "GET",
      token,
    });
  },
};

export const firewallsApi = {
  list(): Promise<Firewall[]> {
    return apiFetch<Firewall[]>("/api/firewalls", { method: "GET" });
  },
  create(payload: CreateFirewallRequest): Promise<Firewall> {
    return apiFetch<Firewall>("/api/firewalls", {
      method: "POST",
      body: payload,
    });
  },
  update(id: number, payload: UpdateFirewallRequest): Promise<Firewall> {
    return apiFetch<Firewall>(`/api/firewalls/${id}`, {
      method: "PATCH",
      body: payload,
    });
  },
  remove(id: number): Promise<void> {
    return apiFetch<void>(`/api/firewalls/${id}`, {
      method: "DELETE",
    });
  },
  importAnsible(): Promise<ImportAnsibleResponse> {
    return apiFetch<ImportAnsibleResponse>("/api/firewalls/import-ansible", {
      method: "POST",
    });
  },
  probe(payload: ProbeRequest = {}): Promise<ProbeResponse> {
    return apiFetch<ProbeResponse>("/api/firewalls/probe", {
      method: "POST",
      body: payload,
    });
  },
  probeOne(id: number): Promise<ProbeFirewallResult> {
    return apiFetch<ProbeFirewallResult>(`/api/firewalls/${id}/probe`, {
      method: "POST",
    });
  },
};

export const modulesApi = {
  inspect<T = Record<string, unknown>>(
    module: SophosModule,
    firewallId: number,
    options: InspectOptions = {}
  ): Promise<InspectResponse<T>> {
    const query = new URLSearchParams({ firewall_id: String(firewallId) });
    if (options.kind) query.set("kind", options.kind);
    if (options.user_type) query.set("user_type", options.user_type);
    if (options.search) query.set("search", options.search);
    if (options.include_raw_xml) query.set("include_raw_xml", "true");
    return apiFetch<InspectResponse<T>>(
      `/api/modules/${module}/inspect?${query.toString()}`,
      { method: "GET" }
    );
  },
};

export interface JobStreamHandlers {
  onEvent: (event: JobStreamEvent) => void;
  onError?: (err: Event) => void;
}

export const jobsApi = {
  create(payload: CreateJobRequest): Promise<CreateJobResponse> {
    return apiFetch<CreateJobResponse>("/api/jobs", {
      method: "POST",
      body: payload,
    });
  },
  list(params: { limit?: number; offset?: number; module?: string } = {}): Promise<Job[]> {
    const search = new URLSearchParams();
    if (params.limit !== undefined) search.set("limit", String(params.limit));
    if (params.offset !== undefined) search.set("offset", String(params.offset));
    if (params.module) search.set("module", params.module);
    const query = search.toString();
    return apiFetch<Job[]>("/api/jobs" + (query ? "?" + query : ""), { method: "GET" });
  },
  get(id: number): Promise<Job> {
    return apiFetch<Job>(`/api/jobs/${id}`, { method: "GET" });
  },
  getStreamUrl(id: number): string {
    return `${API_BASE_URL}/api/jobs/${id}/stream`;
  },
  subscribe(id: number, handlers: JobStreamHandlers): () => void {
    const source = new EventSource(jobsApi.getStreamUrl(id), {
      withCredentials: true,
    });

    const handleParsed = (raw: MessageEvent<string>, fallbackEvent: string) => {
      try {
        const parsed = JSON.parse(raw.data) as Partial<JobStreamEvent>;
        handlers.onEvent({
          event: parsed.event ?? fallbackEvent,
          job_id: parsed.job_id ?? id,
          status: parsed.status,
          item: parsed.item,
          message: parsed.message,
        });
      } catch {
        // Ignore malformed keepalive/comment frames
      }
    };

    source.onmessage = (e) => handleParsed(e, "item_update");
    source.addEventListener("item_update", (e) =>
      handleParsed(e as MessageEvent<string>, "item_update")
    );
    source.addEventListener("job_update", (e) =>
      handleParsed(e as MessageEvent<string>, "job_update")
    );
    source.addEventListener("done", (e) => {
      handleParsed(e as MessageEvent<string>, "done");
      source.close();
    });
    source.onerror = (err) => {
      handlers.onError?.(err);
    };

    return () => {
      source.close();
    };
  },
};

export const snapshotsApi = {
  rollback(snapshotId: number): Promise<RollbackResponse> {
    return apiFetch<RollbackResponse>(`/api/snapshots/${snapshotId}/rollback`, {
      method: "POST",
    });
  },
};

export interface AuditLogsFilter {
  limit?: number;
  offset?: number;
  firewall_id?: number;
  action?: string;
}

export const auditApi = {
  list(params?: AuditLogsFilter): Promise<AuditLog[]> {
    const search = new URLSearchParams();
    if (params?.limit !== undefined) search.set("limit", String(params.limit));
    if (params?.offset !== undefined) search.set("offset", String(params.offset));
    if (params?.firewall_id !== undefined) {
      search.set("firewall_id", String(params.firewall_id));
    }
    if (params?.action) search.set("action", params.action);
    const qs = search.toString();
    return apiFetch<AuditLog[]>(`/api/audit-logs${qs ? `?${qs}` : ""}`, {
      method: "GET",
    });
  },
};
