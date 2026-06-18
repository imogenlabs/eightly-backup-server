import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Badge } from '@/components/ui/badge';
import { SkeletonCard } from '@/components/ui/skeletons';
import { formatDate } from '@/lib/utils';
import { apiFetch } from '../../../services/api';

interface DatastoreOptions {
  name: string;
  path: string;
  comment: string;
  removable: boolean;
  last_seen: string | null;
  mounted: boolean;
}

export default function OptionsTab({ name }: { name: string }) {
  const [options, setOptions] = useState<DatastoreOptions | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [comment, setComment] = useState('');
  const [removable, setRemovable] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    setLoading(true);
    fetch(`/api/datastores/${name}/options`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (d.success && d.data) {
          setOptions(d.data);
          setComment(d.data.comment ?? '');
          setRemovable(!!d.data.removable);
        }
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [name]);

  const handleSave = async () => {
    setError('');
    setSuccess('');
    setSaving(true);
    try {
      const res = await apiFetch(`/api/datastores/${name}/options`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ comment, removable }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setOptions(data.data);
      setSuccess('Options saved.');
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Unknown error');
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <SkeletonCard lines={3} />;

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Datastore Options</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-2">
          <Label>Name</Label>
          <Input value={options?.name ?? name} disabled className="bg-muted" />
        </div>
        <div className="space-y-2">
          <Label>Path</Label>
          <Input value={options?.path ?? '--'} disabled className="bg-muted" />
        </div>
        <div className="space-y-2">
          <Label>Comment</Label>
          <Input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Optional description" />
        </div>

        <div className="rounded-md border border-border p-3 space-y-3">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={removable}
              onChange={(e) => setRemovable(e.target.checked)}
              className="mt-0.5 h-4 w-4 rounded border-input accent-foreground"
            />
            <span className="space-y-0.5">
              <span className="block text-sm text-foreground">Removable / rotation disk</span>
              <span className="block text-xs text-muted-foreground">
                Auto-runs this datastore's verify, prune and GC jobs when the disk is reconnected, and alerts if it
                hasn't been seen in 7 days.
              </span>
            </span>
          </label>

          {options?.removable && (
            <div className="flex items-center justify-between border-t border-border/50 pt-3 text-xs">
              <div className="flex items-center gap-2">
                <span className="text-muted-foreground">Status</span>
                {options.mounted ? (
                  <Badge variant="outline" style={{ color: 'var(--success)', borderColor: 'color-mix(in srgb, var(--success) 30%, transparent)' }}>
                    Mounted
                  </Badge>
                ) : (
                  <Badge variant="outline" className="text-muted-foreground">Not mounted</Badge>
                )}
              </div>
              <div className="flex items-center gap-2">
                <span className="text-muted-foreground">Last seen</span>
                <span className="font-mono text-foreground">{options.last_seen ? formatDate(options.last_seen) : 'Never'}</span>
              </div>
            </div>
          )}
        </div>

        {error && <p className="text-sm text-destructive">{error}</p>}
        {success && <p className="text-sm" style={{ color: 'var(--success)' }}>{success}</p>}
        <div className="flex justify-end">
          <Button onClick={handleSave} disabled={saving}>
            {saving ? 'Saving...' : 'Save'}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
