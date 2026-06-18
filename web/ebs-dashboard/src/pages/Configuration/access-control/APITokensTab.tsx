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

interface TokenRow {
  name: string;
  userid: string;
  token_id: string;
  expire: string;
  comment: string;
  enabled: boolean;
  created_at: string;
}

export default function APITokensTab() {
  const [tokens, setTokens] = useState<TokenRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ name: '', expire: '', comment: '' });
  const [error, setError] = useState('');
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadTokens = () => {
    setLoading(true);
    fetch('/api/config/acl/tokens', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setTokens(d.data ?? []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadTokens(); }, []);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await apiFetch('/api/config/acl/tokens', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...form, enabled: true }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ name: '', expire: '', comment: '' });
      setCopied(false);
      setCreatedToken(data.data?.token ?? null);
      loadTokens();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const handleDelete = async (name: string) => {
    if (!confirm('Delete this API token?')) return;
    await apiFetch(`/api/config/acl/tokens/${name}`, { method: 'DELETE' });
    loadTokens();
  };

  return (
    <>
      <div className="flex items-center justify-end">
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Token
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">API Tokens</CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={5} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Token Name</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">User</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Expire</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-20">Actions</th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 text-foreground font-mono">{t.name}</td>
                    <td className="py-2 px-3 text-muted-foreground">{t.userid || '—'}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.expire || 'Never'}</td>
                    <td className="py-2 px-3 text-xs text-muted-foreground">{t.comment || '—'}</td>
                    <td className="py-2 px-3">
                      <Button
                        variant="ghost"
                        size="sm"
                        className="h-7 w-7 p-0 text-destructive hover:text-destructive"
                        title="Delete token"
                        onClick={() => handleDelete(t.name)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {tokens.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-sm text-muted-foreground">
                      No API tokens configured.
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
            <DialogTitle>Add API Token</DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label>Token Name</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
              <p className="text-xs text-muted-foreground">The token is scoped to your user and shown once on creation.</p>
            </div>
            <div className="space-y-2">
              <Label>Expire</Label>
              <Input type="date" value={form.expire} onChange={(e) => setForm({ ...form, expire: e.target.value })} />
            </div>
            <div className="space-y-2">
              <Label>Comment</Label>
              <Input value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setShowAdd(false)}>Cancel</Button>
            <Button onClick={handleCreate}>Create</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={createdToken !== null} onOpenChange={(o) => { if (!o) setCreatedToken(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Copy your API token</DialogTitle>
          </DialogHeader>
          <div className="space-y-3">
            <p className="text-sm text-muted-foreground">
              This is the only time the token is shown. Copy it now — it cannot be retrieved again.
            </p>
            <div className="flex gap-2">
              <Input readOnly value={createdToken ?? ''} className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
              <Button
                variant="outline"
                onClick={() => { if (createdToken) { navigator.clipboard?.writeText(createdToken); setCopied(true); } }}
              >
                {copied ? 'Copied' : 'Copy'}
              </Button>
            </div>
          </div>
          <DialogFooter>
            <Button onClick={() => setCreatedToken(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
