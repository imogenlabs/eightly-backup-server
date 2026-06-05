import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { SkeletonTable } from '@/components/ui/skeletons';
import { Plus, Trash2, Bell, TestTube } from 'lucide-react';

interface NotificationTarget {
  name: string;
  type: string;
  endpoint: string;
  comment: string;
  enabled: boolean;
}

export default function Notifications() {
  const [targets, setTargets] = useState<NotificationTarget[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ name: '', type: 'smtp', endpoint: '', comment: '' });
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    fetch('/api/config/notifications', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setTargets(d.data || []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await fetch('/api/config/notifications', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, enabled: true }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ name: '', type: 'smtp', endpoint: '', comment: '' });
      load();
    } catch (e: any) { setError(e.message); }
  };

  const handleDelete = async (name: string) => {
    if (!confirm('Remove this notification target?')) return;
    await fetch(`/api/config/notifications/${name}`, { method: 'DELETE', credentials: 'include' });
    load();
  };

  const handleTest = async (name: string) => {
    try {
      const res = await fetch(`/api/config/notifications/${name}/test`, { method: 'POST', credentials: 'include' });
      const data = await res.json();
      alert(data.success ? 'Test notification sent.' : `Failed: ${data.error}`);
    } catch { alert('Failed to send test notification.'); }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Notifications</h2>
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Target
        </Button>
      </div>

      <p className="text-xs text-muted-foreground">
        Stale-backup alerts are active: enabled targets are notified automatically when a backup group goes more than 24h without a new backup. Use “Test” to confirm a target delivers.
      </p>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Bell className="h-4 w-4" />
            Notification Targets
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={6} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Type</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Endpoint</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Status</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-24">Actions</th>
                </tr>
              </thead>
              <tbody>
                {targets.map((t) => (
                  <tr key={t.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{t.name}</td>
                    <td className="py-2 px-3"><Badge variant="secondary" className="text-xs">{t.type}</Badge></td>
                    <td className="py-2 px-3 text-muted-foreground truncate max-w-[200px]">{t.endpoint}</td>
                    <td className="py-2 px-3">
                      <Badge variant="outline" className="text-xs" style={{ color: t.enabled ? 'var(--success)' : 'var(--muted-foreground)', borderColor: t.enabled ? 'color-mix(in srgb, var(--success) 30%, transparent)' : undefined }}>
                        {t.enabled ? 'Enabled' : 'Disabled'}
                      </Badge>
                    </td>
                    <td className="py-2 px-3 text-muted-foreground">{t.comment || '—'}</td>
                    <td className="py-2 px-3">
                      <div className="flex gap-1">
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0" title="Test" onClick={() => handleTest(t.name)}>
                          <TestTube className="h-3.5 w-3.5" />
                        </Button>
                        <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive" onClick={() => handleDelete(t.name)}>
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {targets.length === 0 && (
                  <tr><td colSpan={6} className="py-8 text-center text-sm text-muted-foreground">No notification targets configured.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={setShowAdd}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader><DialogTitle>Add Notification Target</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2"><Label>Name</Label><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="space-y-2">
              <Label>Type</Label>
              <select className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value })}>
                <option value="smtp">SMTP (Email)</option>
                <option value="webhook">Webhook</option>
                <option value="gotify">Gotify</option>
              </select>
            </div>
            <div className="space-y-2"><Label>Endpoint</Label><Input value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} placeholder="e.g. smtp://mail.example.com:587" /></div>
            <div className="space-y-2"><Label>Comment</Label><Input value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowAdd(false)}>Cancel</Button>
            <Button onClick={handleCreate}>Add</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
