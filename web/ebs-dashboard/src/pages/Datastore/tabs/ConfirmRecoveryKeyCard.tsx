import { useRef, useState } from 'react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { CheckCircle2, KeyRound, Loader2, AlertCircle } from 'lucide-react';
import { computeRecoveryKeyConfirmMac, parseRecoveryKey } from '@/lib/recoveryKey';
import { formatDate } from '@/lib/utils';
import { recoveryKeyApi } from '../../../services/api';

export default function ConfirmRecoveryKeyCard({
  datastoreName,
  confirmedAt,
  onConfirmed,
}: {
  datastoreName: string;
  confirmedAt?: string;
  onConfirmed?: (at: string) => void;
}) {
  const [keyText, setKeyText] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const clearInputs = () => {
    setKeyText('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleFilePick = async (file: File | undefined) => {
    if (!file) return;
    const text = await file.text();
    setKeyText(text);
    setResult(null);
  };

  const handleConfirm = async () => {
    const raw = keyText;
    if (!raw.trim()) return;
    setBusy(true);
    setResult(null);

    try {
      const keyBytes = parseRecoveryKey(raw);
      const chalRes = await recoveryKeyApi.challenge(datastoreName);
      const mac = await computeRecoveryKeyConfirmMac(keyBytes, datastoreName, chalRes.data.challenge);
      clearInputs();
      const confirmRes = await recoveryKeyApi.confirm(datastoreName, chalRes.data.id, mac);
      const at = confirmRes.data.confirmed_at;
      setResult({ ok: true, text: 'Your saved recovery key matches this datastore.' });
      onConfirmed?.(at);
    } catch (err: unknown) {
      clearInputs();
      setResult({
        ok: false,
        text: err instanceof Error ? err.message : 'Could not confirm the recovery key.',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-2">
        <CardTitle className="text-sm font-semibold flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-primary" />
          Confirm your recovery key
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Check that the recovery key you saved matches this datastore. Your key stays in your browser and is never sent to the server.
        </p>

        {confirmedAt && (
          <p className="text-xs flex items-center gap-1.5" style={{ color: 'var(--success)' }}>
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>Recovery key confirmed {formatDate(confirmedAt)}</span>
          </p>
        )}

        <div className="space-y-2">
          <input
            ref={fileInputRef}
            type="file"
            accept=".txt,text/plain"
            aria-label="Choose recovery key file"
            className="text-xs text-muted-foreground file:mr-2 file:h-7 file:rounded-md file:border file:border-input file:bg-background file:px-2 file:text-xs file:text-foreground"
            onChange={(e) => void handleFilePick(e.target.files?.[0])}
            disabled={busy}
          />
          <textarea
            aria-label="Paste your recovery key"
            className="w-full rounded-md border border-input bg-background p-2 font-mono text-xs text-foreground"
            rows={3}
            placeholder="Paste your saved recovery key file or 64-character key here"
            value={keyText}
            onChange={(e) => setKeyText(e.target.value)}
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
          />
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-8 gap-1.5"
            disabled={busy || !keyText.trim()}
            onClick={() => void handleConfirm()}
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
            Confirm recovery key
          </Button>
        </div>

        {result && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-md border p-2.5 text-xs"
            style={
              result.ok
                ? {
                    color: 'var(--success)',
                    borderColor: 'color-mix(in srgb, var(--success) 35%, transparent)',
                    backgroundColor: 'color-mix(in srgb, var(--success) 8%, transparent)',
                  }
                : {
                    color: 'var(--destructive)',
                    borderColor: 'color-mix(in srgb, var(--destructive) 35%, transparent)',
                    backgroundColor: 'color-mix(in srgb, var(--destructive) 8%, transparent)',
                  }
            }
          >
            {result.ok ? (
              <CheckCircle2 className="h-4 w-4 shrink-0" />
            ) : (
              <AlertCircle className="h-4 w-4 shrink-0" />
            )}
            <span>{result.text}</span>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
