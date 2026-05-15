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
import { Plus, Trash2, Signal } from 'lucide-react';

interface TrafficRule {
  name: string;
  rate_in: string;
  rate_out: string;
  burst_in: string;
  burst_out: string;
  network: string;
  timeframe: string;
  comment: string;
}

export default function TrafficControl() {
  const [rules, setRules] = useState<TrafficRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [form, setForm] = useState({ name: '', rate_in: '', rate_out: '', burst_in: '', burst_out: '', network: '', timeframe: '', comment: '' });
  const [error, setError] = useState('');

  const load = () => {
    setLoading(true);
    fetch('/api/config/traffic-control', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setRules(d.data || []); })
      .catch(() => {})
      .finally(() => setLoading(false));
  };

  useEffect(() => { load(); }, []);

  const handleCreate = async () => {
    setError('');
    try {
      const res = await fetch('/api/config/traffic-control', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setShowAdd(false);
      setForm({ name: '', rate_in: '', rate_out: '', burst_in: '', burst_out: '', network: '', timeframe: '', comment: '' });
      load();
    } catch (e: any) { setError(e.message); }
  };

  const handleDelete = async (name: string) => {
    if (!confirm('Remove this rule?')) return;
    await fetch(`/api/config/traffic-control/${name}`, { method: 'DELETE', credentials: 'include' });
    load();
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Traffic Control</h2>
        <Button size="sm" onClick={() => setShowAdd(true)} className="gap-2">
          <Plus className="h-4 w-4" />
          Add Rule
        </Button>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Signal className="h-4 w-4" />
            Bandwidth Throttling Rules
          </CardTitle>
        </CardHeader>
        <CardContent>
          {loading ? <SkeletonTable cols={9} /> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border text-left">
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Rule</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Rate In</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Rate Out</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Burst In</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Burst Out</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Networks</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Timeframes</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground">Comment</th>
                  <th className="py-2 px-3 text-xs font-medium text-muted-foreground w-16">Actions</th>
                </tr>
              </thead>
              <tbody>
                {rules.map((r) => (
                  <tr key={r.name} className="border-b border-border/50 hover:bg-accent/30">
                    <td className="py-2 px-3 font-mono text-foreground">{r.name}</td>
                    <td className="py-2 px-3 text-foreground">{r.rate_in || '—'}</td>
                    <td className="py-2 px-3 text-foreground">{r.rate_out || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.burst_in || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.burst_out || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.network || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.timeframe || '—'}</td>
                    <td className="py-2 px-3 text-muted-foreground">{r.comment || '—'}</td>
                    <td className="py-2 px-3">
                      <Button variant="ghost" size="sm" className="h-7 w-7 p-0 text-destructive" onClick={() => handleDelete(r.name)}>
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </td>
                  </tr>
                ))}
                {rules.length === 0 && (
                  <tr><td colSpan={9} className="py-8 text-center text-sm text-muted-foreground">No traffic control rules configured.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={showAdd} onOpenChange={setShowAdd}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader><DialogTitle>Add Traffic Control Rule</DialogTitle></DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2"><Label>Rule Name</Label><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2"><Label>Rate In (e.g. 10M)</Label><Input value={form.rate_in} onChange={(e) => setForm({ ...form, rate_in: e.target.value })} /></div>
              <div className="space-y-2"><Label>Rate Out (e.g. 10M)</Label><Input value={form.rate_out} onChange={(e) => setForm({ ...form, rate_out: e.target.value })} /></div>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2"><Label>Burst In</Label><Input value={form.burst_in} onChange={(e) => setForm({ ...form, burst_in: e.target.value })} /></div>
              <div className="space-y-2"><Label>Burst Out</Label><Input value={form.burst_out} onChange={(e) => setForm({ ...form, burst_out: e.target.value })} /></div>
            </div>
            <div className="space-y-2"><Label>Networks (comma-separated)</Label><Input value={form.network} onChange={(e) => setForm({ ...form, network: e.target.value })} placeholder="e.g. 192.168.1.0/24" /></div>
            <div className="space-y-2"><Label>Timeframes</Label><Input value={form.timeframe} onChange={(e) => setForm({ ...form, timeframe: e.target.value })} placeholder="e.g. mon..fri 8:00-17:00" /></div>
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
