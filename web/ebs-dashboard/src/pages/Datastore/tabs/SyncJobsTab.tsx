import { useEffect, useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { SkeletonTable } from '@/components/ui/skeletons';
import { Plus, Trash2, Play, Loader2, Pencil } from 'lucide-react';
import { apiFetch } from '../../../services/api';

interface SyncJob {
  id: string;
  name: string;
  remote: string;
  remote_datastore: string;
  direction: string;
  target?: string;
  schedule: string;
  bandwidth_limit: string;
  next_run: string;
  owner: string;
  comment: string;
}

function formatNextRun(s: string): string {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : d.toLocaleString();
}

interface Task {
  type: string;
  status: 'running' | 'done' | 'failed';
  current: number;
  total: number;
  stage: string;
  eta_seconds: number;
}

function formatEta(s: number): string {
  if (s <= 0) return '--';
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m ${s % 60}s` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

const emptyForm = {
  name: '',
  remote: '',
  remote_datastore: '',
  direction: 'pull',
  target: '',
  schedule: 'daily',
  bandwidth_limit: '',
  comment: '',
};

export default function SyncJobsTab({ name }: { name: string }) {
  const [jobs, setJobs] = useState<SyncJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [editing, setEditing] = useState<string | null>(null); // job name being edited, or null for create
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');
  const [running, setRunning] = useState<string | null>(null);
  const [task, setTask] = useState<Task | null>(null);
  const [runMsg, setRunMsg] = useState('');
  const [runErr, setRunErr] = useState('');
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => () => { if (pollRef.current) clearInterval(pollRef.current); }, []);

  const pollTask = () => {
    fetch(`/api/datastores/${name}/tasks`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (!d.success) return;
        const t = (d.data as Task[]).find((x) => x.type === 'sync');
        if (t) setTask(t);
      })
      .catch(() => {});
  };

  const runJob = async (jobName: string) => {
    if (running) return;
    setRunning(jobName);
    setRunMsg('');
    setRunErr('');
    setTask(null);
    pollRef.current = setInterval(pollTask, 1000);
    try {
      const res = await apiFetch(`/api/datastores/${name}/sync-jobs/${jobName}/run`, {
        method: 'POST',
      });
      const data = await res.json();
      if (!data.success) {
        setRunErr(data.error || 'sync failed');
      } else {
        const r = data.data;
        const errs = (r.errors ?? []).length;
        const pushed = (r.snapshots_pushed || 0) > 0 || (r.chunks_pushed || 0) > 0;
        const verb = pushed ? 'Pushed' : 'Pulled';
        const snaps = (r.snapshots_pushed || 0) + (r.snapshots_pulled || 0);
        const chunks = (r.chunks_pushed || 0) + (r.chunks_pulled || 0);
        const fixed = r.snapshots_repaired ? `, finished ${r.snapshots_repaired} incomplete cloud copy(s)` : '';
        setRunMsg(`${verb} ${snaps} snapshot(s) (${r.snapshots_skipped} already present)${fixed}, ${chunks} chunk(s)${errs ? `, ${errs} error(s)` : ''}.`);
        if (errs) setRunErr((r.errors as string[]).join('; '));
      }
    } catch (e: unknown) {
      setRunErr(e instanceof Error ? e.message : 'sync failed');
    } finally {
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
      setRunning(null);
      setTask(null);
    }
  };

  const loadJobs = () => {
    setLoading(true);
    fetch(`/api/datastores/${name}/sync-jobs`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setJobs(d.data ?? []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadJobs(); }, [name]);

  const openCreate = () => { setEditing(null); setForm({ ...emptyForm }); setError(''); setShowAdd(true); };
  const openEdit = (job: SyncJob) => {
    setEditing(job.name);
    setForm({
      name: job.name,
      remote: job.remote,
      remote_datastore: job.remote_datastore,
      direction: job.direction || 'pull',
      target: job.target || '',
      schedule: job.schedule || 'daily',
      bandwidth_limit: job.bandwidth_limit ?? '',
      comment: job.comment ?? '',
    });
    setError('');
    setShowAdd(true);
  };

  const handleSave = async () => {
    setError('');
    try {
      const url = editing
        ? `/api/datastores/${name}/sync-jobs/${editing}`
        : `/api/datastores/${name}/sync-jobs`;
      const res = await apiFetch(url, {
        method: editing ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setEditing(null);
      setForm({ ...emptyForm });
      loadJobs();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Unknown error');
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Delete this sync job?')) return;
    await apiFetch(`/api/datastores/${name}/sync-jobs/${id}`, { method: 'DELETE' });
    loadJobs();
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={openCreate} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Sync Job
        </Button>
      </div>

      {(running || runMsg || runErr) && (
        <div className="rounded-md border border-border bg-secondary/40 p-2.5 space-y-1.5">
          {running && (
            <>
              <div className="flex justify-between text-xs">
                <span className="text-foreground">{task?.stage ? `Syncing ${task.stage}` : 'Starting sync…'}</span>
                <span className="text-muted-foreground font-mono">
                  {task && task.total > 0 ? `${((task.current / task.total) * 100).toFixed(0)}% · ETA ${formatEta(task.eta_seconds)}` : 'connecting…'}
                </span>
              </div>
              <div className="h-2 rounded-full bg-secondary overflow-hidden">
                <div
                  className={`h-full rounded-full bg-primary transition-all ${task && task.total > 0 ? '' : 'animate-pulse w-1/3'}`}
                  style={task && task.total > 0 ? { width: `${Math.min((task.current / task.total) * 100, 100)}%` } : undefined}
                />
              </div>
            </>
          )}
          {!running && runMsg && <p className="text-xs text-foreground">{runMsg}</p>}
          {!running && runErr && <p className="text-xs text-destructive">{runErr}</p>}
        </div>
      )}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Sync Jobs</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={9} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Remote</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Remote Datastore</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Direction</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Schedule</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Bandwidth</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Next Run</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-40">Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{job.name}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.remote}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.remote_datastore}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground capitalize">{job.direction || 'pull'}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.schedule}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.bandwidth_limit || 'Unlimited'}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{formatNextRun(job.next_run)}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.comment || '--'}</td>
                    <td className="py-2 px-3">
                      <div className="flex items-center gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 px-2 gap-1.5"
                          title="Run this sync now"
                          disabled={!!running}
                          onClick={() => runJob(job.name)}
                        >
                          {running === job.name ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                          <span className="text-xs">Run</span>
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 w-7 p-0"
                          title="Edit job"
                          disabled={!!running}
                          onClick={() => openEdit(job)}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                          title="Delete job"
                          disabled={!!running}
                          onClick={() => handleDelete(job.name)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {jobs.length === 0 && (
                  <tr>
                    <td colSpan={9} className="py-8 text-center text-sm text-muted-foreground">
                      No sync jobs configured.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={(o) => { setShowAdd(o); if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{editing ? 'Edit Sync Job' : 'Add Sync Job'}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Name</Label>
              <Input value={form.name} disabled={!!editing} className={editing ? 'bg-muted' : ''} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Job name" />
            </div>
            <div className="space-y-2">
              <Label>Remote</Label>
              <Input value={form.remote} onChange={(e) => setForm({ ...form, remote: e.target.value })} placeholder="Configured remote name" />
            </div>
            <div className="space-y-2">
              <Label>Remote Datastore</Label>
              <Input value={form.remote_datastore} onChange={(e) => setForm({ ...form, remote_datastore: e.target.value })} placeholder="Datastore name on remote" />
            </div>
            <div className="space-y-2">
              <Label>Direction</Label>
              <select
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
                value={form.direction}
                onChange={(e) => setForm({ ...form, direction: e.target.value })}
              >
                <option value="pull">Pull (remote → local)</option>
                <option value="push">Push (local → remote)</option>
                <option value="cloud">Cloud (local → S3/B2/R2)</option>
              </select>
            </div>
            {form.direction === 'cloud' && (
              <div className="space-y-2">
                <Label>Cloud target</Label>
                <Input value={form.target || ''} onChange={(e) => setForm({ ...form, target: e.target.value })} placeholder="Configured Cloud Target name" />
              </div>
            )}
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label>Schedule</Label>
                <select
                  className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
                  value={form.schedule}
                  onChange={(e) => setForm({ ...form, schedule: e.target.value })}
                >
                  <option value="hourly">Hourly</option>
                  <option value="daily">Daily</option>
                  <option value="weekly">Weekly</option>
                  <option value="monthly">Monthly</option>
                </select>
              </div>
              <div className="space-y-2">
                <Label>Bandwidth limit</Label>
                <Input value={form.bandwidth_limit} onChange={(e) => setForm({ ...form, bandwidth_limit: e.target.value })} placeholder="e.g. 10M (blank = unlimited)" />
              </div>
            </div>
            <div className="space-y-2">
              <Label>Comment</Label>
              <Input value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} placeholder="Optional" />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => { setShowAdd(false); setEditing(null); }}>Cancel</Button>
            <Button onClick={handleSave}>{editing ? 'Save' : 'Create'}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
