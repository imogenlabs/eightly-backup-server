import { useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Download, KeyRound, Loader2, CloudDownload } from 'lucide-react';
import { parseRecoveryKey } from '@/lib/recoveryKey';
import { useAuth } from '../../../contexts/AuthContext';
import { apiFetch } from '../../../services/api';

// Saving this datastore's recovery key, and bringing a cloud copy back into it
// with a saved key (EBS-212). Both are admin actions.
export default function RecoveryCard({ name, cloudTargets, onImported }: { name: string; cloudTargets: { name: string }[]; onImported?: () => void }) {
  const { user } = useAuth();
  const [busy, setBusy] = useState<'key' | 'import' | null>(null);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [target, setTarget] = useState('');
  const [key, setKey] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const clearKeyInput = () => {
    setKey('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  if (user?.role !== 'admin') return null;
  const chosenTarget = target || cloudTargets[0]?.name || '';

  const downloadKey = async () => {
    setBusy('key');
    setError('');
    setMessage('');
    try {
      const res = await apiFetch(`/api/datastores/${name}/recovery-key`, { method: 'POST', credentials: 'include' });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || 'could not get the recovery key');
      }
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `${name}-recovery-key.txt`;
      a.click();
      URL.revokeObjectURL(url);
      setMessage('Recovery key downloaded. Keep it somewhere other than this server, such as a password manager.');
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'could not get the recovery key');
    } finally {
      setBusy(null);
    }
  };

  const restore = async () => {
    if (!chosenTarget || !key.trim()) return;
    try {
      parseRecoveryKey(key);
    } catch (e: unknown) {
      clearKeyInput();
      setMessage('');
      setError(e instanceof Error ? e.message : 'restore from cloud failed');
      return;
    }
    setBusy('import');
    setError('');
    setMessage('');
    try {
      const res = await apiFetch(`/api/datastores/${name}/cloud-import?target=${encodeURIComponent(chosenTarget)}`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recovery_key: key }),
      });
      const d = await res.json();
      if (!d.success) throw new Error(d.error || 'restore from cloud failed');
      const r = d.data;
      setMessage(`Restored ${r.snapshots_imported} backup(s) from ${chosenTarget}${r.snapshots_skipped ? ` (${r.snapshots_skipped} already here)` : ''}.`);
      clearKeyInput();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'restore from cloud failed');
    } finally {
      setBusy(null);
      // Even a restore that failed part way may have brought some backups in.
      onImported?.();
    }
  };

  const readKeyFile = async (file: File | undefined) => {
    if (file) setKey(await file.text());
  };

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-2">
        <CardTitle className="text-sm font-semibold flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-primary" />
          Recovery
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Every backup in this datastore, and its cloud copy, is encrypted with this datastore's key. Save the recovery key
          somewhere other than this server: if the server is lost, it is the only way to restore the cloud copy.
        </p>
        <Button size="sm" variant="outline" className="h-7 gap-1.5" disabled={!!busy} onClick={downloadKey}>
          {busy === 'key' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
          Download recovery key
        </Button>

        {cloudTargets.length > 0 && (
          <div className="space-y-2 border-t border-border/50 pt-3">
            <p className="text-xs text-muted-foreground">
              Restore from cloud: bring every backup in a cloud target into this datastore, using the recovery key saved
              from the server that made them.
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <select
                className="h-7 rounded-md border border-input bg-background px-2 text-xs text-foreground"
                value={chosenTarget}
                onChange={(e) => setTarget(e.target.value)}
                disabled={!!busy}
              >
                {cloudTargets.map((tg) => <option key={tg.name} value={tg.name}>{tg.name}</option>)}
              </select>
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,text/plain"
                className="text-xs text-muted-foreground file:mr-2 file:h-7 file:rounded-md file:border file:border-input file:bg-background file:px-2 file:text-xs file:text-foreground"
                onChange={(e) => readKeyFile(e.target.files?.[0])}
                disabled={!!busy}
              />
            </div>
            <textarea
              className="w-full rounded-md border border-input bg-background p-2 font-mono text-xs text-foreground"
              rows={2}
              placeholder="Or paste the recovery key"
              value={key}
              onChange={(e) => setKey(e.target.value)}
              disabled={!!busy}
            />
            <Button size="sm" variant="outline" className="h-7 gap-1.5" disabled={!!busy || !key.trim() || !chosenTarget} onClick={restore}>
              {busy === 'import' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CloudDownload className="h-3.5 w-3.5" />}
              Restore from cloud
            </Button>
          </div>
        )}

        {message && <p className="text-xs text-foreground rounded-md border border-border bg-secondary/40 p-2.5">{message}</p>}
        {error && <p className="text-xs text-destructive">{error}</p>}
      </CardContent>
    </Card>
  );
}
