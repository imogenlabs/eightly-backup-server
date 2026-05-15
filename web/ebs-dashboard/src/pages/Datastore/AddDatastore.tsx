import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Archive } from 'lucide-react';

export default function AddDatastore() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: '', path: '', comment: '' });
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    if (!form.name.trim()) { setError('Name is required'); return; }
    if (!form.path.trim()) { setError('Path is required'); return; }
    setCreating(true);
    try {
      const res = await fetch('/api/datastores', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(form),
      });
      const data = await res.json();
      if (!data.success) { setError(data.error); return; }
      navigate(`/datastore/${form.name}`);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-4">
      <h2 className="text-lg font-semibold text-foreground">Add Datastore</h2>

      <Card className="max-w-lg">
        <CardHeader className="pb-2">
          <CardTitle className="text-sm flex items-center gap-2">
            <Archive className="h-4 w-4" />
            New Datastore
          </CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label>Name</Label>
              <Input
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="e.g., backups"
              />
              <p className="text-xs text-muted-foreground">Alphanumeric, no spaces. Used as the datastore identifier.</p>
            </div>
            <div className="space-y-2">
              <Label>Backing Directory</Label>
              <Input
                value={form.path}
                onChange={(e) => setForm({ ...form, path: e.target.value })}
                placeholder="e.g., /mnt/backups"
              />
              <p className="text-xs text-muted-foreground">Absolute path to the directory that will store backup data.</p>
            </div>
            <div className="space-y-2">
              <Label>Comment (optional)</Label>
              <Input
                value={form.comment}
                onChange={(e) => setForm({ ...form, comment: e.target.value })}
                placeholder="e.g., Primary backup storage"
              />
            </div>
            {error && <p className="text-sm text-destructive">{error}</p>}
            <div className="flex gap-2 pt-2">
              <Button type="button" variant="outline" onClick={() => navigate('/dashboard')}>Cancel</Button>
              <Button type="submit" disabled={creating}>
                {creating ? 'Creating...' : 'Create Datastore'}
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
