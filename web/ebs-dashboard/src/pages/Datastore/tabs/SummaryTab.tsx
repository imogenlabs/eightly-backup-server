import { useEffect, useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { SkeletonCard } from '@/components/ui/skeletons';
import { formatBytes, formatDate } from '@/lib/utils';
import { Loader2, Play } from 'lucide-react';
import { apiFetch } from '../../../services/api';
import RecoveryCard from './RecoveryCard';
import PausedNotice, { type CleanupPause } from './PausedNotice';

interface DatastoreStatus {
  total: number;
  used: number;
  available: number;
  usage_percent: number;
  backup_count: number;
  chunk_count: number;
  chunk_bytes: number;
  chunk_human: string;
  dedup_ratio: number;
  gc_status: {
    last_gc_time: string | null;
    cleanup_skipped_since?: string | null;
    last_cleanup?: { unfinished_removed?: number } | null;
    paused?: CleanupPause | null;
    dedup_factor: number;
  };
}

interface Task {
  id: string;
  type: string;
  datastore: string;
  status: 'running' | 'done' | 'failed';
  current: number;
  total: number;
  stage: string;
  eta_seconds: number;
  error?: string;
}

function formatEta(s: number): string {
  if (s <= 0) return '--';
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const sec = s % 60;
  if (m < 60) return sec ? `${m}m ${sec}s` : `${m}m`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

export default function SummaryTab({ name }: { name: string }) {
  const [status, setStatus] = useState<DatastoreStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [running, setRunning] = useState<'gc' | 'verify' | 'cloud-push' | null>(null);
  const [task, setTask] = useState<Task | null>(null);
  const [result, setResult] = useState<string>('');
  const [cloudTargets, setCloudTargets] = useState<{ name: string }[]>([]);
  const [cloudTarget, setCloudTarget] = useState('');
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const loadStatus = () => {
    fetch(`/api/datastores/${name}/status`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setStatus(d.data); })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    setLoading(true);
    loadStatus();
    fetch('/api/config/s3-targets', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (d.success && Array.isArray(d.data)) {
          setCloudTargets(d.data);
          if (d.data[0]) setCloudTarget(d.data[0].name);
        }
      })
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [name]);

  useEffect(() => () => { if (pollRef.current) clearInterval(pollRef.current); }, []);

  const poll = (type: string) => {
    fetch(`/api/datastores/${name}/tasks`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (!d.success) return;
        const t = (d.data as Task[]).find((x) => x.type === type);
        if (t) setTask(t);
      })
      .catch(() => {});
  };

  const runOp = async (type: 'gc' | 'verify') => {
    if (running) return;
    setRunning(type);
    setResult('');
    setError('');
    setTask(null);
    pollRef.current = setInterval(() => poll(type), 1000);
    try {
      const res = await apiFetch(`/api/datastores/${name}/${type}`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!data.success) {
        setError(data.error || `${type} failed`);
      } else if (type === 'gc' && data.data) {
        setResult(`Removed ${data.data.chunks_removed} chunk${data.data.chunks_removed === 1 ? '' : 's'}, freed ${data.data.bytes_freed_human}.`);
      } else if (type === 'verify' && data.data) {
        const v = data.data;
        const repaired = (v.chunks_repaired ?? 0) > 0 ? `, ${v.chunks_repaired} repaired` : '';
        const unrep = (v.chunks_unrepairable ?? 0) > 0 ? `, ${v.chunks_unrepairable} unrepairable` : '';
        const already = (v.snapshots_already_verified ?? 0) > 0 ? `, ${v.snapshots_already_verified} already verified` : '';
        setResult(`Checked ${v.snapshots_checked} snapshot${v.snapshots_checked === 1 ? '' : 's'}${already}, ${v.chunks_ok} chunks OK, ${v.chunks_missing} missing, ${v.chunks_corrupt} corrupt${repaired}${unrep}.`);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : `${type} failed`);
    } finally {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      setRunning(null);
      setTask(null);
      loadStatus();
    }
  };

  const runCloudPush = async () => {
    if (running || !cloudTarget) return;
    setRunning('cloud-push');
    setResult('');
    setError('');
    setTask(null);
    pollRef.current = setInterval(() => poll('cloud-push'), 1000);
    try {
      const res = await apiFetch(`/api/datastores/${name}/cloud-push?target=${encodeURIComponent(cloudTarget)}`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!data.success) {
        setError(data.error || 'cloud push failed');
      } else {
        const p = data.data;
        const errs = (p.errors ?? []).length;
        const fixed = p.snapshots_repaired ? `, finished ${p.snapshots_repaired} incomplete cloud copy(s)` : '';
        setResult(`Pushed ${p.snapshots_pushed} snapshot(s) (${p.snapshots_skipped} already in cloud)${fixed}, ${p.chunks_pushed} chunk(s), ${formatBytes(p.bytes_pushed)}${errs ? `, ${errs} error(s)` : ''}.`);
        if (errs) setError((p.errors as string[]).join('; '));
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'cloud push failed');
    } finally {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      setRunning(null);
      setTask(null);
    }
  };

  if (loading) return <SkeletonCard lines={5} />;

  if (error && !status) return <p className="text-sm text-destructive">{error}</p>;

  const pct = status?.usage_percent ?? 0;
  const taskPct = task && task.total > 0 ? (task.current / task.total) * 100 : 0;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {status?.gc_status.paused && (
        <PausedNotice key={name} name={name} pause={status.gc_status.paused} onChanged={loadStatus} />
      )}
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
              <p className="text-xs text-muted-foreground">Backups</p>
              <p className="text-sm font-semibold text-foreground">{status?.backup_count ?? 0}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">Available</p>
              <p className="text-sm font-semibold text-foreground">{status ? formatBytes(status.available) : '--'}</p>
            </div>
            <div>
              <p className="text-xs text-muted-foreground">Used</p>
              <p className="text-sm font-semibold text-foreground">{status ? formatBytes(status.used) : '--'}</p>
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
        <CardHeader className="pb-2 flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-sm">Maintenance</CardTitle>
          <div className="flex gap-2">
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1.5"
              disabled={!!running}
              onClick={() => runOp('verify')}
            >
              {running === 'verify' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              Verify
            </Button>
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1.5"
              disabled={!!running}
              onClick={() => runOp('gc')}
            >
              {running === 'gc' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
              Run GC
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          {running && (
            <div className="space-y-1.5 rounded-md border border-border bg-secondary/40 p-2.5">
              <div className="flex justify-between text-xs">
                <span className="text-foreground capitalize">{task?.stage ?? (running === 'gc' ? 'running garbage collection' : 'running verify')}</span>
                <span className="text-muted-foreground font-mono">
                  {task && task.total > 0 ? `${taskPct.toFixed(0)}% · ETA ${formatEta(task.eta_seconds)}` : 'starting…'}
                </span>
              </div>
              <div className="h-2 rounded-full bg-secondary overflow-hidden">
                <div
                  className={`h-full rounded-full bg-primary transition-all ${task && task.total > 0 ? '' : 'animate-pulse w-1/3'}`}
                  style={task && task.total > 0 ? { width: `${Math.min(taskPct, 100)}%` } : undefined}
                />
              </div>
            </div>
          )}
          {result && !running && <p className="text-xs text-foreground rounded-md border border-border bg-secondary/40 p-2.5">{result}</p>}
          {error && status && <p className="text-xs text-destructive">{error}</p>}
          <div className="flex justify-between py-1.5">
            <span className="text-xs text-muted-foreground">Last GC</span>
            <span className="text-xs text-foreground font-mono">
              {status?.gc_status?.last_gc_time ? formatDate(status.gc_status.last_gc_time) : 'Never'}
            </span>
          </div>
          {(status?.gc_status?.last_cleanup?.unfinished_removed ?? 0) > 0 && (
            <p className="text-xs text-muted-foreground">
              Last cleanup removed {status!.gc_status.last_cleanup!.unfinished_removed} unfinished backup{status!.gc_status.last_cleanup!.unfinished_removed === 1 ? '' : 's'} left by interrupted transfers.
            </p>
          )}
          {status?.gc_status?.cleanup_skipped_since && (
            <p className="text-xs text-muted-foreground">
              Cleanup skipped: nothing changed since {formatDate(status.gc_status.cleanup_skipped_since)}.
            </p>
          )}
          <div className="flex justify-between py-1.5">
            <span className="text-xs text-muted-foreground">Dedup Factor</span>
            <span className="text-xs text-foreground font-mono">{(status?.gc_status?.dedup_factor ?? 1).toFixed(2)}x</span>
          </div>

          {cloudTargets.length > 0 && (
            <div className="flex items-center justify-between gap-2 border-t border-border/50 pt-3">
              <span className="text-xs text-muted-foreground">Offsite</span>
              <div className="flex items-center gap-2">
                <select
                  className="h-7 rounded-md border border-input bg-background px-2 text-xs text-foreground"
                  value={cloudTarget}
                  onChange={(e) => setCloudTarget(e.target.value)}
                  disabled={!!running}
                >
                  {cloudTargets.map((tg) => <option key={tg.name} value={tg.name}>{tg.name}</option>)}
                </select>
                <Button size="sm" variant="outline" className="h-7 gap-1.5" disabled={!!running} onClick={runCloudPush}>
                  {running === 'cloud-push' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  Push to cloud
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
      <RecoveryCard name={name} cloudTargets={cloudTargets} onImported={loadStatus} />
    </div>
  );
}
