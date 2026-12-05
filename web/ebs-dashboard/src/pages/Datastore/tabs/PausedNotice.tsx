import { useState } from 'react';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { apiFetch } from '../../../services/api';

export interface CleanupPause {
  since: string;
  key: string;
  reasons: string[];
  snapshots_removed?: number;
}

// Shown while cleanup deletes nothing because backups have gone that the
// server did not remove: a disk of the array may be absent.
export default function PausedNotice({ name, pause, onChanged }: { name: string; pause: CleanupPause; onChanged: () => void }) {
  // The pause the owner is being asked about: fixed when the dialog opens, so
  // a status reload behind it cannot change what they confirm.
  const [asking, setAsking] = useState<CleanupPause | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const accept = async () => {
    if (!asking) return;
    setSaving(true);
    setError('');
    try {
      const res = await apiFetch(`/api/datastores/${name}/gc-accept`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: asking.key }),
      });
      const data = await res.json();
      if (!data.success) setError(data.error || 'Could not carry on.');
      setAsking(null);
      // Either way the page shows what is true now: gone, or what changed.
      onChanged();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Could not carry on.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className="lg:col-span-2" style={{ borderColor: 'var(--warning)' }}>
      <CardContent className="pt-4 space-y-3">
        <div className="flex items-start gap-2">
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" style={{ color: 'var(--warning)' }} />
          <div className="space-y-2 min-w-0">
            <p className="text-sm font-semibold text-foreground">Cleanup is paused</p>
            <p className="text-xs text-muted-foreground">
              {pause.snapshots_removed
                ? `Before cleanup paused, retention removed ${pause.snapshots_removed} expired backup${pause.snapshots_removed === 1 ? '' : 's'}. No backup data has been deleted.`
                : 'Nothing has been deleted.'}{' '}
              If a disk is missing, bring it back: the next scheduled cleanup carries on by itself, or run garbage collection to carry on at once.
            </p>
            <ul className="text-xs text-foreground list-disc pl-4 space-y-0.5">
              {pause.reasons.map((r) => <li key={r} className="break-words">{r}</li>)}
            </ul>
            {error && !asking && <p className="text-xs text-destructive">{error}</p>}
            <Button size="sm" variant="outline" className="h-7" onClick={() => { setError(''); setAsking(pause); }}>
              They are gone, carry on
            </Button>
          </div>
        </div>
      </CardContent>
      <Dialog open={!!asking} onOpenChange={(open) => { if (!saving && !open) setAsking(null); }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Carry on without these backups?</DialogTitle>
            <DialogDescription>
              The data of the backups listed will be deleted for good at the next cleanup. If a disk is only missing
              for now, cancel and bring it back.
            </DialogDescription>
          </DialogHeader>
          <ul className="text-xs text-foreground list-disc pl-4 space-y-0.5 max-h-48 overflow-y-auto">
            {asking?.reasons.map((r) => <li key={r} className="break-words">{r}</li>)}
          </ul>
          {error && <p className="text-xs text-destructive">{error}</p>}
          <DialogFooter>
            <Button variant="outline" disabled={saving} onClick={() => setAsking(null)}>Cancel</Button>
            <Button variant="destructive" disabled={saving} onClick={accept}>
              {saving && <Loader2 className="h-3.5 w-3.5 mr-1.5 animate-spin" />}
              They are gone, carry on
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
