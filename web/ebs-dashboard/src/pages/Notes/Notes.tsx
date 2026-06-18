import { useEffect, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Save } from 'lucide-react';
import { apiFetch } from '../../services/api';

export default function Notes() {
  const [notes, setNotes] = useState('');
  const [saved, setSaved] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    fetch('/api/node/notes', { credentials: 'include' })
      .then((r) => r.json())
      .then((d) => { if (d.success) setNotes(d.data || ''); })
      .catch(() => {});
  }, []);

  const handleSave = async () => {
    setSaving(true);
    try {
      await apiFetch('/api/node/notes', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes }),
      });
      setSaved(true);
    } catch {
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-foreground">Notes</h2>
        <Button
          size="sm"
          onClick={handleSave}
          disabled={saved || saving}
          className="gap-2"
        >
          <Save className="h-4 w-4" />
          {saving ? 'Saving...' : saved ? 'Saved' : 'Save'}
        </Button>
      </div>
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Server Notes</CardTitle>
        </CardHeader>
        <CardContent>
          <textarea
            className="w-full min-h-[400px] p-3 rounded-md bg-background border border-border text-foreground text-sm font-mono resize-y focus:outline-none focus:ring-2 focus:ring-primary"
            value={notes}
            onChange={(e) => { setNotes(e.target.value); setSaved(false); }}
            placeholder="Add notes about this backup server..."
          />
        </CardContent>
      </Card>
    </div>
  );
}
