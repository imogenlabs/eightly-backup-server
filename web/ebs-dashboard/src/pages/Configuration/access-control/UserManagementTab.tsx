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
import { Plus, Trash2, KeyRound } from 'lucide-react';

interface UserRow {
  id: string;
  username: string;
  email: string;
  role: string;
  status: string;
  created_at: string;
  last_login_at?: string;
}

export default function UserManagementTab() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [showReset, setShowReset] = useState<string | null>(null);
  const [form, setForm] = useState({ username: '', email: '', password: '', role: 'user' });
  const [resetPw, setResetPw] = useState('');
  const [error, setError] = useState('');

  const loadUsers = () => {
    setLoading(true);
    fetch('/api/users', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setUsers(d.data); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadUsers(); }, []);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await fetch('/api/users', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ username: '', email: '', password: '', role: 'user' });
      loadUsers();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm('Delete this user?')) return;
    await fetch(`/api/users/${id}`, { method: 'DELETE', credentials: 'include' });
    loadUsers();
  };

  const handleResetPassword = async () => {
    if (!showReset) return;
    setError('');
    try {
      const res = await fetch(`/api/users/${showReset}/reset-password`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ new_password: resetPw }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowReset(null);
      setResetPw('');
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add User
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">User Management</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={6} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Username</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Email</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Role</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Status</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Created</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-24">Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{u.username}</td>
                    <td className="py-2 px-3 text-muted-foreground">{u.email || '—'}</td>
                    <td className="py-2 px-3">
                      <Badge variant={u.role === 'admin' ? 'default' : 'secondary'} className="text-xs">
                        {u.role}
                      </Badge>
                    </td>
                    <td className="py-2 px-3">
                      <Badge variant="outline" className="text-xs" style={{ color: 'var(--success)', borderColor: 'color-mix(in srgb, var(--success) 30%, transparent)' }}>
                        {u.status}
                      </Badge>
                    </td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">
                      {new Date(u.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-2 px-3">
                      <div className="flex gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 w-7 p-0"
                          title="Reset password"
                          onClick={() => { setShowReset(u.id); setResetPw(''); }}
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                          title="Delete user"
                          onClick={() => handleDelete(u.id)}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
                {users.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-sm text-muted-foreground">
                      No users found.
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
            <DialogTitle>Add User</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Username</Label>
              <Input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />
            </div>
            <div className="space-y-2">
              <Label>Email</Label>
              <Input type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            </div>
            <div className="space-y-2">
              <Label>Password</Label>
              <Input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
            </div>
            <div className="space-y-2">
              <Label>Role</Label>
              <select
                className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
                value={form.role}
                onChange={(e) => setForm({ ...form, role: e.target.value })}
              >
                <option value="user">User</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowAdd(false)}>Cancel</Button>
            <Button onClick={handleCreate}>Create</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!showReset} onOpenChange={() => setShowReset(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Reset Password</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>New Password</Label>
              <Input type="password" value={resetPw} onChange={(e) => setResetPw(e.target.value)} />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowReset(null)}>Cancel</Button>
            <Button onClick={handleResetPassword}>Reset</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
