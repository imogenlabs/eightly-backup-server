import { useCallback, useEffect, useState } from 'react';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { SkeletonCard } from '@/components/ui/skeletons';
import { CheckCircle2, AlertTriangle, RefreshCw, PlayCircle } from 'lucide-react';
import { useAuth } from '../../../contexts/AuthContext';
import { readinessApi, type ReadinessReport } from '../../../services/api';
import ReadinessMachineRow from './ReadinessMachineRow';
import ConfirmRecoveryKeyCard from './ConfirmRecoveryKeyCard';

export default function ReadinessTab({ name }: { name: string }) {
  const { user } = useAuth();
  const [report, setReport] = useState<ReadinessReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [testNote, setTestNote] = useState('');
  const [testing, setTesting] = useState(false);

  const testNow = async () => {
    setTesting(true);
    setTestNote('');
    try {
      await readinessApi.testNow(name);
      setTestNote('Test restore started. The result appears here when it finishes; press Refresh to look.');
    } catch (err: unknown) {
      setTestNote(err instanceof Error ? err.message : 'Could not start a test restore.');
    } finally {
      setTesting(false);
    }
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await readinessApi.get(name);
      setReport(res.data);
      setError('');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not load readiness status.');
    } finally {
      setLoading(false);
    }
  }, [name]);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading && !report) {
    return (
      <div className="space-y-4">
        <SkeletonCard lines={2} />
        <SkeletonCard lines={4} />
      </div>
    );
  }

  if (error && !report) {
    return (
      <Card className="bg-card border-border">
        <CardContent className="p-4 flex items-center justify-between gap-3">
          <p className="text-sm text-destructive">{error}</p>
          <Button size="sm" variant="outline" onClick={() => void load()}>
            Try again
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (!report) return null;

  const isYes = report.answer === 'yes';
  const hasFailure = report.machines.some((m) => m.state === 'failed');
  const accentToken = isYes ? 'var(--success)' : hasFailure ? 'var(--destructive)' : 'var(--warning)';

  return (
    <div className="space-y-4">
      {/* Top answer line */}
      <Card
        className="bg-card"
        style={{
          borderColor: `color-mix(in srgb, ${accentToken} 40%, transparent)`,
          backgroundColor: `color-mix(in srgb, ${accentToken} 8%, var(--card))`,
        }}
      >
        <CardContent className="p-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            {isYes ? (
              <CheckCircle2 className="h-6 w-6 shrink-0 mt-0.5" style={{ color: accentToken }} />
            ) : (
              <AlertTriangle className="h-6 w-6 shrink-0 mt-0.5" style={{ color: accentToken }} />
            )}
            <div className="space-y-1">
              <p className="text-lg font-semibold text-foreground">{report.line}</p>
              <p className="text-xs text-muted-foreground">
                Recovery checks put your files back together and compare them with what was backed up.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {user?.role === 'admin' && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-8 gap-1.5"
                onClick={() => void testNow()}
                disabled={testing}
              >
                <PlayCircle className="h-3.5 w-3.5" />
                Test restore now
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-8 gap-1.5"
              onClick={() => void load()}
              disabled={loading}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </Button>
          </div>
          {testNote && (
            <p className="w-full text-xs text-muted-foreground" role="status">
              {testNote}
            </p>
          )}
        </CardContent>
      </Card>

      {/* Per-machine rows */}
      {report.machines.length === 0 ? (
        <Card className="bg-card border-border">
          <CardContent className="p-4 text-sm text-muted-foreground">
            No backups have finished in this datastore yet.
          </CardContent>
        </Card>
      ) : (
        <div className="space-y-3">
          {report.machines.map((machine) => (
            <ReadinessMachineRow
              key={`${machine.backup_type}/${machine.backup_id}`}
              datastoreName={name}
              machine={machine}
            />
          ))}
        </div>
      )}

      {/* Confirm your recovery key (admin-only action) */}
      {user?.role === 'admin' && (
        <ConfirmRecoveryKeyCard
          datastoreName={name}
          confirmedAt={report.recovery_key_confirmed_at}
          onConfirmed={(at) =>
            setReport((prev) => (prev ? { ...prev, recovery_key_confirmed_at: at } : prev))
          }
        />
      )}
    </div>
  );
}
