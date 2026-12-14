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
  cleanup_schedule: string;
  recovery_check: string;
}

export default function OptionsTab({ name }: { name: string }) {
  const [options, setOptions] = useState<DatastoreOptions | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [comment, setComment] = useState({ value: '', edited: false });
  const [removable, setRemovable] = useState({ value: false, edited: false });
  // edited is true only once the schedule was changed here: nothing else may send it.
  const [schedule, setSchedule] = useState({ value: 'daily', edited: false });
  const [testRestore, setTestRestore] = useState({ value: 'weekly', edited: false });
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  useEffect(() => {
    // The tab is mounted afresh for each datastore (keyed by name), so it
    // starts empty. A reply that arrives after it is gone is not for it.
    let stale = false;
    fetch(`/api/datastores/${name}/options`, { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => {
        if (!stale && d.success && d.data) {
          setOptions(d.data);
          setComment({ value: d.data.comment ?? '', edited: false });
          setRemovable({ value: !!d.data.removable, edited: false });
          setSchedule({ value: d.data.cleanup_schedule ?? 'daily', edited: false });
          setTestRestore({ value: d.data.recovery_check ?? 'weekly', edited: false });
        } else if (!stale) {
          setError(d.error || 'Could not load this datastore\'s options.');
        }
      })
      .catch((e) => {
        if (!stale) setError(e.message);
      })
      .finally(() => {
        if (!stale) setLoading(false);
      });
    return () => {
      stale = true;
    };
  }, [name]);

  const handleSave = async () => {
    setError('');
    setSuccess('');
    setSaving(true);
    const sent = schedule;
    const sentRemovable = removable;
    const sentComment = comment;
    const sentTestRestore = testRestore;
    try {
      const res = await apiFetch(`/api/datastores/${name}/options`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...(sentComment.edited ? { comment: sentComment.value } : {}),
          // Sent only when changed here, so one edit never undoes what someone
          // else has changed since this tab loaded.
          ...(sentRemovable.edited ? { removable: sentRemovable.value } : {}),
          ...(sent.edited ? { cleanup_schedule: sent.value } : {}),
          ...(sentTestRestore.edited ? { recovery_check: sentTestRestore.value } : {}),
        }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      setOptions(data.data);
      // The box takes what the server kept, unless it was typed in again meanwhile.
      setComment((cur) => (cur === sentComment ? { value: data.data.comment ?? '', edited: false } : cur));
      // Show what the server now holds, unless the schedule was changed again
      // while this save was on its way.
      setRemovable((cur) => (cur === sentRemovable ? { value: !!data.data.removable, edited: false } : cur));
      setSchedule((cur) => (cur === sent ? { value: data.data.cleanup_schedule ?? 'daily', edited: false } : cur));
      setTestRestore((cur) => (cur === sentTestRestore ? { value: data.data.recovery_check ?? 'weekly', edited: false } : cur));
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
          <Input value={comment.value} onChange={(e) => setComment({ value: e.target.value, edited: true })} placeholder="Optional description" />
        </div>
        <div className="space-y-2">
          <Label htmlFor="cleanup-schedule">Cleanup schedule</Label>
          <select
            id="cleanup-schedule"
            className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
            value={schedule.value}
            onChange={(e) => setSchedule({ value: e.target.value, edited: true })}
          >
            <option value="hourly">Hourly</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
          </select>
          <p className="text-xs text-muted-foreground">
            How often expired backups are removed and their space freed. A cleanup that finds nothing changed since the
            last one is skipped without reading the drives. Once the last full cleanup is a week old, the next scheduled one runs in full.
          </p>
        </div>

        <div className="space-y-2">
          <Label htmlFor="test-restore">Test restore</Label>
          <select
            id="test-restore"
            className="w-full h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground"
            value={testRestore.value}
            onChange={(e) => setTestRestore({ value: e.target.value, edited: true })}
          >
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
            <option value="off">Off</option>
          </select>
          <p className="text-xs text-muted-foreground">
            How often the server rebuilds each machine's newest backup and compares it with what the backup recorded,
            without writing anything to disk. The results are on the Readiness tab.
          </p>
        </div>

        <div className="rounded-md border border-border p-3 space-y-3">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={removable.value}
              onChange={(e) => setRemovable({ value: e.target.checked, edited: true })}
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
          <Button onClick={handleSave} disabled={saving || !options}>
            {saving ? 'Saving...' : 'Save'}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
