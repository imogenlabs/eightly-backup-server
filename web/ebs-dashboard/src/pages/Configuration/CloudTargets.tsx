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
import { Plus, Trash2, Cloud, Pencil } from 'lucide-react';

interface S3Target {
  name: string;
  endpoint: string;
  bucket: string;
  region: string;
  access_key_id: string;
  prefix: string;
  use_ssl: boolean;
  object_lock_days: number;
  comment: string;
  has_secret?: boolean;
}

const emptyForm = {
  name: '', endpoint: '', bucket: '', region: '', access_key_id: '',
  secret_key: '', prefix: '', use_ssl: true, object_lock_days: 0, comment: '',
};

export default function CloudTargets() {
  const [targets, setTargets] = useState<S3Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    fetch('/api/config/s3-targets', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setTargets(d.data || []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };
  useEffect(() => { load(); }, []);

  const openCreate = () => { setEditing(null); setForm({ ...emptyForm }); setError(''); setShowAdd(true); };
  const openEdit = (t: S3Target) => {
    setEditing(t.name);
    setForm({
      name: t.name, endpoint: t.endpoint, bucket: t.bucket, region: t.region,
      access_key_id: t.access_key_id, secret_key: '', prefix: t.prefix,
      use_ssl: t.use_ssl, object_lock_days: t.object_lock_days, comment: t.comment ?? '',
    });
    setError('');
    setShowAdd(true);
  };

  const handleSave = async () => {
    setError('');
    try {
      const url = editing ? `/api/config/s3-targets/${editing}` : '/api/config/s3-targets';
      const res = await fetch(url, {
        method: editing ? 'PUT' : 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, object_lock_days: Number(form.object_lock_days) || 0 }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setEditing(null);
      setForm({ ...emptyForm });
      load();
    } catch (e: any) { setError(e.message); }
  };

  const handleDelete = async (name: string) => {
    if (!confirm('Remove this cloud target?')) return;
    await fetch(`/api/config/s3-targets/${name}`, { method: 'DELETE', credentials: 'include' });
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Cloud Targets</h2>
        <Button size="sm" onClick={openCreate} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Cloud Target
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Cloud className="h-4 w-4" />
            S3-Compatible Offsite (AWS / Backblaze B2 / R2 / Wasabi)
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={7} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Endpoint</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Bucket</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Key</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Object Lock</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-24">Actions</th>
                </tr>
              </thead>
              <tbody>
                {targets.map((t) => (
                  <tr key={t.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{t.name}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.endpoint}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.bucket}{t.prefix ? `/${t.prefix}` : ''}</td>
                    <td className="py-2 px-3">
                      {t.has_secret
                        ? <span className="text-xs" style={{ color: 'var(--success)' }}>Set</span>
                        : <span className="text-xs text-muted-foreground">—</span>}
                    </td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.object_lock_days > 0 ? `${t.object_lock_days}d immutable` : 'off'}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.comment || '--'}</td>
                    <td className="py-2 px-3">
                      <div className="flex items-center gap-1">
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0" title="Edit" onClick={() => openEdit(t)}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive" title="Remove" onClick={() => handleDelete(t.name)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {targets.length === 0 && (
                  <tr><td colSpan={7} className="py-8 text-center text-sm text-muted-foreground">No cloud targets configured.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={(o) => { setShowAdd(o); if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{editing ? 'Edit Cloud Target' : 'Add Cloud Target'}</DialogTitle></DialogHeader>
          <div className="space-y-3">
            <div className="space-y-2"><Label>Name</Label><Input value={form.name} disabled={!!editing} className={editing ? 'bg-muted' : ''} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="space-y-2"><Label>Endpoint</Label><Input value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} placeholder="s3.us-west-004.backblazeb2.com" /></div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-2"><Label>Bucket</Label><Input value={form.bucket} onChange={(e) => setForm({ ...form, bucket: e.target.value })} /></div>
              <div className="space-y-2"><Label>Region</Label><Input value={form.region} onChange={(e) => setForm({ ...form, region: e.target.value })} placeholder="us-west-004" /></div>
            </div>
            <div className="space-y-2"><Label>Access Key ID</Label><Input value={form.access_key_id} onChange={(e) => setForm({ ...form, access_key_id: e.target.value })} /></div>
            <div className="space-y-2">
              <Label>Secret Key</Label>
              <Input type="password" value={form.secret_key} onChange={(e) => setForm({ ...form, secret_key: e.target.value })} placeholder={editing ? 'leave blank to keep current' : 'application key'} />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-2"><Label>Prefix (optional)</Label><Input value={form.prefix} onChange={(e) => setForm({ ...form, prefix: e.target.value })} placeholder="ebs" /></div>
              <div className="space-y-2"><Label>Object Lock (days)</Label><Input type="number" min={0} value={form.object_lock_days} onChange={(e) => setForm({ ...form, object_lock_days: Number(e.target.value) })} /></div>
            </div>
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={form.use_ssl} onChange={(e) => setForm({ ...form, use_ssl: e.target.checked })} className="h-4 w-4 rounded border-input accent-foreground" />
              <span className="text-sm text-foreground">Use TLS (HTTPS)</span>
            </label>
            <div className="space-y-2"><Label>Comment</Label><Input value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => { setShowAdd(false); setEditing(null); }}>Cancel</Button>
            <Button onClick={handleSave}>{editing ? 'Save' : 'Add'}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
