import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { SkeletonStats, SkeletonCard, SkeletonTaskSummary } from '@/components/ui/skeletons';
import { systemApi, type NodeStatus, type ChunkStats } from '../../services/api';
import { formatBytes } from '@/lib/utils';

function UsageBar({ percent, label, detail }: { percent: number; label: string; detail: string }) {
  return (
    <div className="space-y-1">
      <div className="flex justify-between text-xs">
        <span className="text-muted-foreground">{label}</span>
        <span className="text-foreground">{detail}</span>
      </div>
      <div className="h-2 rounded-full bg-secondary overflow-hidden">
        <div
          className="h-full rounded-full transition-all"
          style={{
            width: `${Math.min(percent, 100)}%`,
            backgroundColor: percent > 90 ? 'var(--destructive)' : percent > 70 ? 'var(--warning)' : 'var(--primary)',
          }}
        />
      </div>
    </div>
  );
}

function InfoRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between py-1.5">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="text-xs text-foreground font-mono">{value}</span>
    </div>
  );
}

export default function Dashboard() {
  const [node, setNode] = useState<NodeStatus | null>(null);
  const [chunks, setChunks] = useState<ChunkStats | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const fetchAll = () => {
      systemApi.nodeStatus()
        .then((res) => { setNode(res.data); setError(''); })
        .catch((err) => setError(err.message));
      systemApi.chunkStats()
        .then((res) => setChunks(res.data))
        .catch(() => {});
    };
    fetchAll();
    const interval = setInterval(fetchAll, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Dashboard</h2>
        {node && (
          <Badge variant="outline" className="text-xs font-mono" style={{ color: 'var(--success)', borderColor: 'color-mix(in srgb, var(--success) 30%, transparent)' }}>
            {node.hostname} (Uptime: {node.uptime})
          </Badge>
        )}
      </div>

      {error && (
        <div className="text-sm text-destructive">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {!node ? <SkeletonStats /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Server Status</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <UsageBar
              percent={node.cpu_usage}
              label="CPU Usage"
              detail={`${node.cpu_usage.toFixed(1)}% of ${node.cpu_count} CPU(s)`}
            />
            <UsageBar
              percent={node.mem_percent}
              label="RAM Usage"
              detail={`${formatBytes(node.mem_used)} / ${formatBytes(node.mem_total)}`}
            />
            <UsageBar
              percent={node.disk_percent}
              label="HD Space (root)"
              detail={`${formatBytes(node.disk_used)} / ${formatBytes(node.disk_total)}`}
            />
            <UsageBar
              percent={node.swap_percent}
              label="SWAP Usage"
              detail={`${formatBytes(node.swap_used)} / ${formatBytes(node.swap_total)}`}
            />
            <Separator className="my-2" />
            <InfoRow label="IO Delay" value={`${node.io_delay.toFixed(2)}%`} />
            <InfoRow label="Load Average" value={node.load_average || '—'} />
            <InfoRow label="CPU(s)" value={`${node.cpu_count}x ${node.cpu_model}`} />
            <InfoRow label="Kernel Version" value={node.kernel_version} />
            <InfoRow label="Boot Mode" value={node.boot_mode} />
          </CardContent>
        </Card>
        )}

        {/* Datastore Usage */}
        {!node ? <SkeletonCard lines={3} /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Datastore Usage</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">No datastores configured yet.</p>
          </CardContent>
        </Card>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Deduplication */}
        {!chunks ? <SkeletonCard lines={3} /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Deduplication</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="flex justify-between py-1.5">
              <span className="text-xs text-muted-foreground">Total Chunks</span>
              <span className="text-xs text-foreground font-mono">{chunks.total_chunks.toLocaleString()}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-xs text-muted-foreground">Chunk Storage</span>
              <span className="text-xs text-foreground font-mono">{chunks.total_human}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-xs text-muted-foreground">Dedup Ratio</span>
              <span className="text-xs text-foreground font-mono">{chunks.dedup_ratio.toFixed(2)}x</span>
            </div>
          </CardContent>
        </Card>
        )}

        {/* Longest Tasks */}
        {!node ? <SkeletonCard lines={3} /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Longest Tasks (30 days)</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">No tasks recorded yet.</p>
          </CardContent>
        </Card>
        )}

        {/* Running Tasks */}
        {!node ? <SkeletonCard lines={3} /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Running Tasks</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">No running tasks.</p>
          </CardContent>
        </Card>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Task Summary */}
        {!node ? <SkeletonTaskSummary /> : (
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Task Summary (30 days)</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-xs">
              <div className="grid grid-cols-4 gap-2 pb-2 border-b border-border font-medium text-muted-foreground">
                <span>Type</span>
                <span className="text-center">Error</span>
                <span className="text-center">Warning</span>
                <span className="text-center">OK</span>
              </div>
              {['Backups', 'Prunes', 'Garbage Collection', 'Syncs', 'Verify'].map((type) => (
                <div key={type} className="grid grid-cols-4 gap-2 py-1.5 border-b border-border/50">
                  <span className="text-foreground">{type}</span>
                  <span className="text-center text-muted-foreground">0</span>
                  <span className="text-center text-muted-foreground">0</span>
                  <span className="text-center text-muted-foreground">0</span>
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
        )}

        {/* Subscription */}
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Subscription</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col items-center justify-center py-6">
            <div className="h-10 w-10 rounded-full bg-success/10 flex items-center justify-center mb-3">
              <span className="text-success text-lg font-bold">✓</span>
            </div>
            <p className="text-sm font-medium text-foreground">Eight.ly Backup Server</p>
            <p className="text-xs text-muted-foreground mt-1">Community Edition</p>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
