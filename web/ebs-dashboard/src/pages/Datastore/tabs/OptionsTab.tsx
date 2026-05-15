import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { SkeletonCard } from '@/components/ui/skeletons';

interface DatastoreOptions {
  name: string;
  path: string;
  comment: string;
}

export default function OptionsTab({ name }: { name: string }) {
  const [options, setOptions] = useState<DatastoreOptions | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [comment, setComment] = useState('');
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
      const res = await fetch(`/api/datastores/${name}/options`, {
        method: 'PUT',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ comment }),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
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
