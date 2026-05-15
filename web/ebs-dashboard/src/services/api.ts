const BASE = '';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    credentials: 'include',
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
  status: () => request<{ success: boolean; configured: boolean; disabled: boolean }>('/api/auth/status'),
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
}

export const systemApi = {
  version: () => request<{ version: string }>('/api/system/version'),
  health: () => request<{ success: boolean; data: any }>('/api/health'),
  nodeStatus: () => request<{ success: boolean; data: NodeStatus }>('/api/node/status'),
  chunkStats: () => request<{ success: boolean; data: ChunkStats }>('/api/node/chunk-stats'),
};

export const datastoreApi = {
  list: () => request<{ success: boolean; data: any[] }>('/api/datastores'),
};

export const taskApi = {
  list: () => request<{ success: boolean; data: any[] }>('/api/tasks'),
};
