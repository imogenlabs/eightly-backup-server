import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { SkeletonCard } from '@/components/ui/skeletons';
import { formatBytes } from '@/lib/utils';

interface DatastoreStatus {
  total: number;
  used: number;
  available: number;
  usage_percent: number;
  backup_count_vm: number;
  backup_count_ct: number;
  backup_count_host: number;
  chunk_count: number;
  chunk_bytes: number;
  chunk_human: string;
  dedup_ratio: number;
  gc_status: string;
  gc_last_run: string;
  gc_next_run: string;
}

export default function SummaryTab({ name }: { name: string }) {
  const [status, setStatus] = useState<DatastoreStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    fetch(`/api/datastores/${name}/status`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setStatus(d.data); })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [name]);

  if (loading) return <SkeletonCard lines={5} />;

  if (error) return <p className="text-sm text-destructive">{error}</p>;

  const pct = status?.usage_percent ?? 0;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Usage</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="space-y-1">
            <div className="flex justify-between text-xs">
              <span className="text-muted-foreground">Storage</span>
              <span className="text-foreground">
                {status ? `${formatBytes(status.used)} / ${formatBytes(status.total)} (${pct.toFixed(1)}%)` : '-- / --'}
              </span>
            </div>
            <div className="h-2 rounded-full bg-secondary overflow-hidden">
              <div
                className="h-full rounded-full transition-all"
                style={{
                  width: `${Math.min(pct, 100)}%`,
                  backgroundColor: pct > 90 ? 'var(--destructive)' : pct > 70 ? 'var(--warning)' : 'var(--primary)',
                }}
              />
            </div>
          </div>
          <div className="grid grid-cols-3 gap-4 pt-2">
            <div>
              <p className="text-xs text-muted-foreground">VM Backups</p>
              <p className="text-sm font-semibold text-foreground">{status?.backup_count_vm ?? 0}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">CT Backups</p>
              <p className="text-sm font-semibold text-foreground">{status?.backup_count_ct ?? 0}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">Host Backups</p>
              <p className="text-sm font-semibold text-foreground">{status?.backup_count_host ?? 0}</p>
            </div>
          </div>
          <div className="grid grid-cols-3 gap-4 pt-2 border-t border-border/50">
            <div>
              <p className="text-xs text-muted-foreground">Chunk Count</p>
              <p className="text-sm font-semibold text-foreground">{(status?.chunk_count ?? 0).toLocaleString()}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">Chunk Storage</p>
              <p className="text-sm font-semibold text-foreground">{status?.chunk_human ?? '0 B'}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">Dedup Ratio</p>
              <p className="text-sm font-semibold text-foreground">{(status?.dedup_ratio ?? 1).toFixed(2)}x</p>
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Garbage Collection</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="flex justify-between py-1.5">
            <span className="text-xs text-muted-foreground">Status</span>
            <span className="text-xs text-foreground font-mono">{status?.gc_status ?? '--'}</span>
          </div>
          <div className="flex justify-between py-1.5">
            <span className="text-xs text-muted-foreground">Last Run</span>
            <span className="text-xs text-foreground font-mono">{status?.gc_last_run ?? 'Never'}</span>
          </div>
          <div className="flex justify-between py-1.5">
            <span className="text-xs text-muted-foreground">Next Run</span>
            <span className="text-xs text-foreground font-mono">{status?.gc_next_run ?? '--'}</span>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
