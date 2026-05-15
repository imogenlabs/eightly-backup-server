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

interface PruneJob {
  id: string;
  name: string;
  schedule: string;
  keep_last: number;
  keep_hourly: number;
  keep_daily: number;
  keep_weekly: number;
  keep_monthly: number;
  keep_yearly: number;
  comment: string;
}

const emptyForm = {
  name: '',
  schedule: 'daily',
  keep_last: 1,
  keep_hourly: 0,
  keep_daily: 7,
  keep_weekly: 4,
  keep_monthly: 6,
  keep_yearly: 1,
  comment: '',
};

export default function PruneGCTab({ name }: { name: string }) {
  const [jobs, setJobs] = useState<PruneJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');

  const loadJobs = () => {
    setLoading(true);
    fetch(`/api/datastores/${name}/prune-gc`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setJobs(d.data ?? []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadJobs(); }, [name]);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await fetch(`/api/datastores/${name}/prune-gc`, {
        method: 'POST',
        credentials: 'include',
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
    if (!confirm('Delete this prune job?')) return;
    await fetch(`/api/datastores/${name}/prune-gc/${id}`, { method: 'DELETE', credentials: 'include' });
    loadJobs();
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Prune Job
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Prune & GC Jobs</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={8} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Schedule</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Keep Last</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Hourly</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Daily</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Weekly</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Monthly</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Yearly</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{job.name}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.schedule}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_last}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_hourly}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_daily}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_weekly}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_monthly}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.keep_yearly}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{job.comment || '--'}</td>
                    <td className="py-2 px-3">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                        title="Delete job"
                        onClick={() => handleDelete(job.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {jobs.length === 0 && (
                  <tr>
                    <td colSpan={10} className="py-8 text-center text-sm text-muted-foreground">
                      No prune jobs configured.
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
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Add Prune Job</DialogTitle>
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
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-2">
                <Label>Keep Last</Label>
                <Input type="number" min={0} value={form.keep_last} onChange={(e) => setForm({ ...form, keep_last: parseInt(e.target.value) || 0 })} />
              </div>
              <div className="space-y-2">
                <Label>Keep Hourly</Label>
                <Input type="number" min={0} value={form.keep_hourly} onChange={(e) => setForm({ ...form, keep_hourly: parseInt(e.target.value) || 0 })} />
              </div>
              <div className="space-y-2">
                <Label>Keep Daily</Label>
                <Input type="number" min={0} value={form.keep_daily} onChange={(e) => setForm({ ...form, keep_daily: parseInt(e.target.value) || 0 })} />
              </div>
              <div className="space-y-2">
                <Label>Keep Weekly</Label>
                <Input type="number" min={0} value={form.keep_weekly} onChange={(e) => setForm({ ...form, keep_weekly: parseInt(e.target.value) || 0 })} />
              </div>
              <div className="space-y-2">
                <Label>Keep Monthly</Label>
                <Input type="number" min={0} value={form.keep_monthly} onChange={(e) => setForm({ ...form, keep_monthly: parseInt(e.target.value) || 0 })} />
              </div>
              <div className="space-y-2">
                <Label>Keep Yearly</Label>
                <Input type="number" min={0} value={form.keep_yearly} onChange={(e) => setForm({ ...form, keep_yearly: parseInt(e.target.value) || 0 })} />
              </div>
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
