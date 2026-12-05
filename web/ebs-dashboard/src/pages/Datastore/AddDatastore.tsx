import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Archive, AlertTriangle, Info } from 'lucide-react';
import { apiFetch } from '../../services/api';

interface PreflightWarning { level: 'warning' | 'info'; message: string }
interface Preflight {
  filesystem?: string;
  network: boolean;
  array: boolean;
  rotational: boolean | null;
  free_gb: number;
  warnings: PreflightWarning[];
}

export default function AddDatastore() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: '', path: '', comment: '' });
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [probe, setProbe] = useState<Preflight | null>(null);

  const runProbe = async () => {
    const path = form.path.trim();
    if (!path.startsWith('/')) { setProbe(null); return; }
    try {
      const res = await fetch(`/api/datastores/probe?path=${encodeURIComponent(path)}`, { credentials: 'include' });
      const data = await res.json();
      setProbe(data.success ? data.data : null);
    } catch {
      setProbe(null);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (!form.name.trim()) { setError('Name is required'); return; }
    if (!form.path.trim()) { setError('Path is required'); return; }
    setCreating(true);
    try {
      const res = await apiFetch('/api/datastores', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      navigate(`/datastore/${form.name}`);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-foreground">Add Datastore</h2>

      <Card className="max-w-lg">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Archive className="h-4 w-4" />
            New Datastore
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label>Name</Label>
              <Input
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g., backups"
              />
              <p className="text-xs text-muted-foreground">Alphanumeric, no spaces. Used as the datastore identifier.</p>
            </div>
            <div className="space-y-2">
              <Label>Backing Directory</Label>
              <Input
                value={form.path}
                onChange={(e) => setForm({ ...form, path: e.target.value })}
                onBlur={runProbe}
                placeholder="e.g., /mnt/backups"
              />
              <p className="text-xs text-muted-foreground">Absolute path to the directory that will store backup data.</p>
              {probe && (probe.warnings.length > 0 || probe.filesystem) && (
                <div className="space-y-1.5 rounded-md border border-border bg-secondary/40 p-2.5">
                  {probe.warnings.map((w, i) => (
                    <div key={i} className="flex items-start gap-2 text-xs">
                      {w.level === 'warning'
                        ? <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" style={{ color: 'var(--warning)' }} />
                        : <Info className="h-3.5 w-3.5 mt-0.5 shrink-0 text-muted-foreground" />}
                      <span className={w.level === 'warning' ? 'text-foreground' : 'text-muted-foreground'}>{w.message}</span>
                    </div>
                  ))}
                  {probe.filesystem && (
                    <p className="text-[11px] text-muted-foreground pl-[22px]">
                      Detected: {probe.filesystem}
                      {probe.rotational === true ? ' · HDD' : probe.rotational === false ? ' · SSD' : ''}
                      {probe.free_gb ? ` · ${probe.free_gb} GB free` : ''}
                    </p>
                  )}
                </div>
              )}
            </div>
            <div className="space-y-2">
              <Label>Comment (optional)</Label>
              <Input
                value={form.comment}
                onChange={(e) => setForm({ ...form, comment: e.target.value })}
                placeholder="e.g., Primary backup storage"
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <div className="flex gap-2 pt-2">
              <Button type="button" variant="outline" onClick={() => navigate('/dashboard')}>Cancel</Button>
              <Button type="submit" disabled={creating}>
                {creating ? 'Creating...' : 'Create Datastore'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
