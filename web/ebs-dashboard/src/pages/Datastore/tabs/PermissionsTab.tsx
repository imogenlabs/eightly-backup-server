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
import { Plus, Trash2 } from 'lucide-react';

interface PermissionRow {
  id: string;
  ugid: string;
  role: string;
  propagate: boolean;
}

const emptyForm = {
  ugid: '',
  role: 'DatastoreAudit',
  propagate: true,
};

export default function PermissionsTab({ name }: { name: string }) {
  const [perms, setPerms] = useState<PermissionRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ ...emptyForm });
  const [error, setError] = useState('');

  const loadPerms = () => {
    setLoading(true);
    fetch(`/api/datastores/${name}/permissions`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setPerms(d.data ?? []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadPerms(); }, [name]);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await fetch(`/api/datastores/${name}/permissions`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ ...emptyForm });
      loadPerms();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Unknown error');
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Delete this permission?')) return;
    await fetch(`/api/datastores/${name}/permissions/${id}`, { method: 'DELETE', credentials: 'include' });
    loadPerms();
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Permission
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Permissions</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={3} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">User/Group</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Role</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Propagate</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {perms.map((p) => (
                  <tr key={p.id} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{p.ugid}</td>
                    <td className="py-2 px-3">
                      <Badge variant="secondary" className="text-xs">{p.role}</Badge>
                    </td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{p.propagate ? 'Yes' : 'No'}</td>
                    <td className="py-2 px-3">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                        title="Delete permission"
                        onClick={() => handleDelete(p.id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {perms.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-8 text-center text-sm text-muted-foreground">
                      No permissions configured for this datastore.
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
            <DialogTitle>Add Permission</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>User/Group</Label>
              <Input value={form.ugid} onChange={(e) => setForm({ ...form, ugid: e.target.value })} placeholder="Username or group" />
            </div>
            <div className="space-y-2">
              <Label>Role</Label>
              <select
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
                value={form.role}
                onChange={(e) => setForm({ ...form, role: e.target.value })}
              >
                <option value="Admin">Admin</option>
                <option value="DatastoreAdmin">DatastoreAdmin</option>
                <option value="DatastoreAudit">DatastoreAudit</option>
                <option value="NoAccess">NoAccess</option>
              </select>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="checkbox"
                id="ds-propagate"
                checked={form.propagate}
                onChange={(e) => setForm({ ...form, propagate: e.target.checked })}
                className="h-4 w-4 rounded border-input"
              />
              <Label htmlFor="ds-propagate">Propagate</Label>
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
