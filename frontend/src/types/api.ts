export type OperatorRole = "admin" | "operator" | "viewer" | (string & {});

export interface Operator {
  id: number;
  username: string;
  role: OperatorRole;
}

export interface LoginRequest {
  username: string;
  password: string;
}

export interface LoginResponse {
  access_token: string;
  token_type?: string;
  operator: Operator;
}

export type ConnectivityStatus =
  | "ONLINE"
  | "OFFLINE"
  | "AUTH_FAIL"
  | "API_OFF"
  | "IP_BLOQUEADO"
  | "API_ERROR"
  | "UNKNOWN";

export interface Firewall {
  id: number;
  name: string;
  candidate_ips: string[];
  active_ip: string | null;
  api_port: number;
  sfos_version: string | null;
  api_version: string | null;
  connectivity_status: ConnectivityStatus;
  last_seen_at: string | null;
  has_credentials: boolean;
  last_error: string | null;
}

export interface CreateFirewallRequest {
  name: string;
  candidate_ips: string[];
  api_port: number;
  group_name?: string;
  username: string;
  password: string;
}

export interface UpdateFirewallRequest {
  name?: string;
  candidate_ips?: string[];
  api_port?: number;
  group_name?: string | null;
  username?: string;
  password?: string;
}

export interface ProbeRequest {
  firewall_ids?: number[];
}

export interface ProbeFirewallResult {
  firewall_id: number;
  name?: string;
  active_ip: string | null;
  sfos_version: string | null;
  api_version: string | null;
  connectivity_status: ConnectivityStatus;
  last_error: string | null;
}

export interface ProbeResponse {
  probed_count: number;
  results: ProbeFirewallResult[];
}

export interface ImportAnsibleResponse {
  imported_count: number;
  updated_count: number;
  skipped_count: number;
  firewalls?: Firewall[];
}

export type SophosModule =
  | "access-profiles"
  | "users"
  | "hosts"
  | "firewall-rules";

export type ModuleOperation =
  | "get"
  | "create"
  | "update"
  | "delete"
  | "assign_profile"
  | "toggle"
  | (string & {});

export interface InspectResponse<T = Record<string, unknown>> {
  firewall_id: number;
  firewall_name?: string;
  module: SophosModule;
  api_version_used: string | null;
  entities: T[];
  count?: number;
  raw_xml?: string;
}

export interface InspectOptions {
  kind?: string;
  user_type?: string;
  search?: string;
  include_raw_xml?: boolean;
}

export type JobStatus =
  | "pending"
  | "running"
  | "completed"
  | "partial_success"
  | "failed"
  | "dry_run_completed"
  | (string & {});

export type JobItemStatus =
  | "pending"
  | "running"
  | "success"
  | "dry_run"
  | "failed"
  | "skipped_offline"
  | "rolled_back"
  | (string & {});

export type JobDiffSummary = string | Record<string, unknown> | null;

export interface JobItem {
  id: number;
  firewall_id: number;
  firewall_name: string;
  status: JobItemStatus;
  api_version_used: string | null;
  diff_summary: JobDiffSummary;
  response_code: string | number | null;
  message: string | null;
  snapshot_id: number | null;
  can_rollback: boolean;
  updated_at?: string | null;
}

export interface Job {
  id: number;
  module: SophosModule;
  operation: string;
  dry_run: boolean;
  status: JobStatus;
  created_at: string;
  completed_at?: string | null;
  operator_username?: string | null;
  total_items?: number;
  success_count?: number;
  failed_count?: number;
  items?: JobItem[];
}

export interface CreateJobRequest {
  module: SophosModule;
  operation: string;
  firewall_ids: number[];
  payload: Record<string, unknown>;
  dry_run: boolean;
}

export interface CreateJobResponse {
  job_id: number;
  status: JobStatus;
}

export interface JobStreamEvent {
  event: "item_update" | "job_update" | "done" | "error" | (string & {});
  job_id: number;
  status?: JobStatus;
  item?: JobItem;
  message?: string;
}

export interface RollbackResponse {
  snapshot_id: number;
  status: string;
  response_code?: string | number | null;
  message: string;
}

export interface AuditLog {
  id: number;
  operator_id?: number | null;
  operator_username?: string | null;
  action: string;
  resource_type: string;
  resource_id?: string | number | null;
  firewall_id?: number | null;
  firewall_name?: string | null;
  details?: Record<string, unknown> | string | null;
  status?: string | null;
  ip_address?: string | null;
  created_at: string;
}
