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
import { Plus, Trash2, Server, Pencil } from 'lucide-react';

interface Remote {
  id: string;
  name: string;
  host: string;
  port: number;
  auth_id: string;
  fingerprint: string;
  comment: string;
  has_token?: boolean;
}

export default function Remotes() {
  const [remotes, setRemotes] = useState<Remote[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const emptyForm = { name: '', host: '', port: '8007', auth_id: '', token: '', fingerprint: '', comment: '' };
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    fetch('/api/config/remotes', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setRemotes(d.data || []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const openCreate = () => { setEditing(null); setForm({ ...emptyForm }); setError(''); setShowAdd(true); };
  const openEdit = (r: Remote) => {
    setEditing(r.name);
    // Token is masked on read; leave it blank to keep the stored one.
    setForm({ name: r.name, host: r.host, port: String(r.port), auth_id: r.auth_id ?? '', token: '', fingerprint: r.fingerprint ?? '', comment: r.comment ?? '' });
    setError('');
    setShowAdd(true);
  };

  const handleSave = async () => {
    setError('');
    try {
      const url = editing ? `/api/config/remotes/${editing}` : '/api/config/remotes';
      const res = await fetch(url, {
        method: editing ? 'PUT' : 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, port: parseInt(form.port) }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setEditing(null);
      setForm({ ...emptyForm });
      load();
    } catch (e: any) { setError(e.message); }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Remove this remote?')) return;
    await fetch(`/api/config/remotes/${id}`, { method: 'DELETE', credentials: 'include' });
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Remotes</h2>
        <Button size="sm" onClick={openCreate} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Remote
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Server className="h-4 w-4" />
            Remote Backup Servers
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={7} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Host</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Auth ID</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Token</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Fingerprint</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {remotes.map((r) => (
                  <tr key={r.id || r.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{r.name}</td>
                    <td className="py-2 px-3 text-foreground">{r.host}:{r.port}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.auth_id}</td>
                    <td className="py-2 px-3">
                      {r.has_token
                        ? <span className="text-xs" style={{ color: 'var(--success)' }}>Set</span>
                        : <span className="text-xs text-muted-foreground">—</span>}
                    </td>
                    <td className="py-2 px-3 text-muted-foreground font-mono text-xs truncate max-w-[200px]">{r.fingerprint || <span className="italic">unpinned</span>}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.comment}</td>
                    <td className="py-2 px-3">
                      <div className="flex items-center gap-1">
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0" title="Edit remote" onClick={() => openEdit(r)}>
                          <Pencil className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive" title="Remove remote" onClick={() => handleDelete(r.name)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {remotes.length === 0 && (
                  <tr><td colSpan={7} className="py-8 text-center text-sm text-muted-foreground">No remotes configured.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={(o) => { setShowAdd(o); if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>{editing ? 'Edit Remote' : 'Add Remote'}</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2"><Label>Name</Label><Input value={form.name} disabled={!!editing} className={editing ? 'bg-muted' : ''} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-2"><Label>Host</Label><Input value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} /></div>
              <div className="space-y-2"><Label>Port</Label><Input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} /></div>
            </div>
            <div className="space-y-2"><Label>Auth ID</Label><Input value={form.auth_id} onChange={(e) => setForm({ ...form, auth_id: e.target.value })} placeholder="user/token name on the remote" /></div>
            <div className="space-y-2">
              <Label>API Token</Label>
              <Input type="password" value={form.token} onChange={(e) => setForm({ ...form, token: e.target.value })} placeholder={editing ? 'leave blank to keep current token' : 'ebs_… (used to authenticate sync)'} />
              <p className="text-xs text-muted-foreground">Create this on the remote under Access Control &gt; API Tokens. The remote stores only its hash; it's shown there once.</p>
            </div>
            <div className="space-y-2">
              <Label>Fingerprint</Label>
              <Input value={form.fingerprint} onChange={(e) => setForm({ ...form, fingerprint: e.target.value })} placeholder="leave blank to pin on first connect (TOFU)" />
            </div>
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
