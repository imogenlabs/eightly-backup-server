const BASE = '';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);

// Read a non-HttpOnly cookie value by name. ebs_csrf is set by the backend
// without HttpOnly precisely so the SPA can echo it back in a request header
// (double-submit CSRF). Returns '' when the cookie is absent.
function readCookie(name: string): string {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const trimmed = part.trimStart();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }
  return '';
}

// apiFetch is the shared fetch wrapper for the dashboard. It always sends the
// session cookie (credentials: 'include') and, for state-changing methods
// (POST/PUT/PATCH/DELETE), echoes the ebs_csrf cookie as the X-CSRF-Token
// header so cookie-authenticated mutations satisfy the backend's double-submit
// CSRF check. GET/HEAD requests are left untouched (no CSRF header).
export function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers = new Headers(init?.headers);
  if (!SAFE_METHODS.has(method)) {
    const token = readCookie('ebs_csrf');
    if (token && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', token);
    }
  }
  return fetch(input, {
    credentials: 'include',
    ...init,
    headers,
  });
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...init?.headers,
    },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `${res.status} ${res.statusText}`);
  }
  return res.json();
}

export const authApi = {
  status: () => request<{ success: boolean; configured: boolean }>('/api/auth/status'),
  login: (username: string, password: string) =>
    request<{ success: boolean; data: any }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request('/api/auth/logout', { method: 'POST' }),
  me: () => request<{ success: boolean; data?: any; configured?: boolean }>('/api/auth/me'),
  setup: (username: string, password: string, email?: string) =>
    request<{ success: boolean; data: any }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password, email }),
    }),
  changePassword: (current_password: string, new_password: string) =>
    request('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    }),
};

export interface NodeStatus {
  hostname: string;
  uptime: string;
  uptime_raw: number;
  cpu_count: number;
  cpu_model: string;
  cpu_usage: number;
  io_delay: number;
  load_average: string;
  mem_total: number;
  mem_used: number;
  mem_free: number;
  mem_percent: number;
  swap_total: number;
  swap_used: number;
  swap_percent: number;
  disk_total: number;
  disk_used: number;
  disk_free: number;
  disk_percent: number;
  kernel_version: string;
  boot_mode: string;
  version: string;
}

export interface ChunkStats {
  total_chunks: number;
  total_bytes: number;
  total_human: string;
  dedup_ratio: number;
  // When the server last counted chunks, and whether it has finished a count at
  // all (EBS-178). Counting is expensive, so these figures are a measurement
  // with a date on it, not a live reading.
  measured_at: string | null;
  measured: boolean;
}

export const systemApi = {
  version: () => request<{ version: string }>('/api/system/version'),
  health: () => request<{ success: boolean; data: any }>('/api/health'),
  nodeStatus: () => request<{ success: boolean; data: NodeStatus }>('/api/node/status'),
  chunkStats: () => request<{ success: boolean; data: ChunkStats }>('/api/node/chunk-stats'),
};

export interface Datastore {
  name: string;
  path: string;
  owner?: string;
  comment: string;
  created_at: string;
  removable: boolean;
}

// Mirrors internal/datastore.Status (GET /api/datastores/{name}/status).
export interface DatastoreStatus {
  total: number;
  used: number;
  available: number;
  usage_percent: number;
  backup_count: number;
  chunk_count: number;
  chunk_bytes: number;
  chunk_human: string;
  dedup_ratio: number;
}

export const datastoreApi = {
  list: () => request<{ success: boolean; data: Datastore[] }>('/api/datastores'),
  status: (name: string) =>
    request<{ success: boolean; data: DatastoreStatus }>(`/api/datastores/${encodeURIComponent(name)}/status`),
};

export type CheckOutcome = 'all_came_back' | 'left_off' | 'failed' | 'could_not_check';

export interface ReadinessBackup {
  backup_time: string;
  time: string;
  size_bytes: number;
}

export interface ReadinessStorageCheck {
  backup_time: string;
  received_at: string;
  outcome: CheckOutcome;
  summary?: string;
}

export interface ReadinessRecoveryCheck {
  backup_time: string;
  received_at: string;
  outcome: CheckOutcome;
  reporter: string;
  sample: boolean;
  files_checked: number;
  files_total: number;
  bytes_checked: number;
  duration_ms: number;
  failed_paths?: string[];
  failed_count: number;
  left_off_count: number;
  summary?: string;
}

export interface MachineReadiness {
  backup_type: string;
  backup_id: string;
  newest_backup: ReadinessBackup;
  newest_storage_check?: ReadinessStorageCheck;
  newest_recovery_check?: ReadinessRecoveryCheck;
  green: boolean;
  sample_checked: boolean;
  sealed: boolean;
  state: 'ready' | 'storage_only' | 'failed' | 'stale' | 'unchecked';
  reason?: string;
  estimated_restore_seconds?: number;
}

export interface ReadinessReport {
  datastore?: string;
  answer: 'yes' | 'no';
  line: string;
  sample_checked_count: number;
  recovery_key_confirmed_at?: string;
  machines: MachineReadiness[];
}

export const readinessApi = {
  get: (name: string) =>
    request<{ success: boolean; data: ReadinessReport }>(`/api/readiness/${encodeURIComponent(name)}`),
  // Test restore now: starts the server's recovery check at once (admin).
  testNow: (name: string) =>
    request<{ success: boolean; data: { started: boolean } }>(
      `/api/datastores/${encodeURIComponent(name)}/recovery-check`,
      { method: 'POST' },
    ),
};

export const recoveryKeyApi = {
  challenge: (name: string) =>
    request<{ success: boolean; data: { id: string; challenge: string } }>(
      `/api/datastores/${encodeURIComponent(name)}/recovery-key/challenge`,
      { method: 'POST' },
    ),
  confirm: (name: string, id: string, mac: string) =>
    request<{ success: boolean; data: { confirmed: boolean; confirmed_at: string } }>(
      `/api/datastores/${encodeURIComponent(name)}/recovery-key/confirm`,
      {
        method: 'POST',
        body: JSON.stringify({ id, mac }),
      },
    ),
};

export const taskApi = {
  list: () => request<{ success: boolean; data: any[] }>('/api/tasks'),
};
