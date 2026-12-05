import { useEffect, useState } from 'react';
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
import { Plus, Trash2 } from 'lucide-react';
import { apiFetch } from '../../../services/api';

interface VerifyJob {
  name: string;
  schedule: string;
  outdated_after: string;
  effective_outdated_after: string;
  outdated_after_understood: boolean;
  next_run: string;
  comment: string;
}

function formatAge(job: VerifyJob): string {
  const age = job.effective_outdated_after || '30d';
  return job.outdated_after_understood === false ? `${age} (the saved value was not understood)` : age;
}

function formatNextRun(s: string): string {
  if (!s) return '—';
  const d = new Date(s);
  return isNaN(d.getTime()) ? s : d.toLocaleString();
}

const emptyForm = {
  name: '',
  schedule: 'daily',
  outdated_after: '30d',
  comment: '',
};

export default function VerifyJobsTab({ name }: { name: string }) {
  const [jobs, setJobs] = useState<VerifyJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');

  const loadJobs = () => {
    setLoading(true);
    fetch(`/api/datastores/${name}/verify-jobs`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setJobs(d.data ?? []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadJobs(); }, [name]);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await apiFetch(`/api/datastores/${name}/verify-jobs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ ...emptyForm });
      loadJobs();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Unknown error');
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Delete this verify job?')) return;
    await apiFetch(`/api/datastores/${name}/verify-jobs/${id}`, { method: 'DELETE' });
    loadJobs();
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Verify Job
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Verify Jobs</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={6} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Schedule</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Re-verify after</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Next Run</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{job.name}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.schedule}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{formatAge(job)}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{formatNextRun(job.next_run)}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.comment || '--'}</td>
                    <td className="py-2 px-3">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                        title="Delete job"
                        onClick={() => handleDelete(job.name)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {jobs.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                      No verify jobs configured.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={setShowAdd}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Add Verify Job</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Name</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Job name" />
            </div>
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
              <Label>Re-verify after</Label>
              <Input value={form.outdated_after} onChange={(e) => setForm({ ...form, outdated_after: e.target.value })} placeholder="e.g. 30d" />
              <p className="text-xs text-muted-foreground">days, for example 30d; 0d reads everything every time</p>
            </div>
            <div className="space-y-2">
              <Label>Comment</Label>
              <Input value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} placeholder="Optional" />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowAdd(false)}>Cancel</Button>
            <Button onClick={handleCreate}>Create</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
